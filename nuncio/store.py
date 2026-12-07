"""Idempotency + persistence store.

SQLite single-file store. `synchronous=FULL` so a committed persist is fsync'd to
disk before we ACK CheckMK (persist-before-ACK). Duplicate keys are ignored
(at-least-once with best-effort dedup). `undelivered()` powers the restart-drain.

External-reader posture: a `busy_timeout` is set on the connection, so a
transient lock contention (e.g. an external process opening its own sqlite
session against the same file) degrades to a short wait rather than an
immediate "database is locked" error. That only covers reads -- an external
session must never WRITE to, or run `wal_checkpoint`/`vacuum` against,
`alerts.db` while nuncio is running; a read-only external session (e.g.
`sqlite3.connect(path, uri=True)` with `mode=ro`) is safe at any time.
"""
import secrets
import sqlite3
import threading
import time

from nuncio.model import CANARY_PREFIX

_STATUS_RECEIVED = "received"

# Short-link code contract, shared with nuncio.server's route parser.
# 6 chars; first 2-9; rest Crockford base32 (no I/L/O/U). 8 * 32^5 = 268M.
SHORT_CODE_FIRST = "23456789"
SHORT_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SHORT_CODE_LEN = 6


class Store:
    # Dashboard columns -- additive, all nullable.
    # `source`/`category`/`severity` are written once at persist() time (they
    # describe the ALERT, known at ingest, and must be recorded even for a
    # row that's later shed/never reaches the engine); the rest are written
    # by the engine via record_stats() as the alert moves through the
    # pipeline. Kept as one dict (name -> SQL type) so both the migration
    # loop and record_stats()'s whitelist derive from a single source of
    # truth -- a column can never be added to one without the other.
    _STATS_COLUMNS = {
        "source": "TEXT", "category": "TEXT", "severity": "TEXT",
        "fingerprint": "TEXT",      # recurrence signature (see nuncio.fingerprint) --
                                     # written at PERSIST time (like source/category/
                                     # severity), NOT via record_stats()
        "outcome": "TEXT",          # enriched|raw (see historical values in old audit rows)
        "fail_stage": "TEXT",       # queue|gather|redact|llm|validate|deadline|delivery|null
        "latency_ms": "INTEGER",    # ingest -> delivered wall time
        "llm_ms": "INTEGER",
        "tokens_in": "INTEGER", "tokens_out": "INTEGER",
        "redaction_count": "INTEGER", "bundle_bytes": "INTEGER",
        "enrichment": "TEXT",       # the delivered analysis text (audit; retention-purged)
        "assist_status": "TEXT",    # deferred|done|failed|skipped|null -- see nuncio.assist.AssistTrack
        "assist_insight": "TEXT",   # the assist plane's (already-redacted) insight text, if any
        "host": "TEXT",             # subject metadata -- persist-time, like source/category/severity
        "service": "TEXT",
        "enrich_format": "TEXT",    # structured|text|null -- see nuncio.engine's format ladder (Phase A)
        "cooldown_key": "TEXT",     # source-scoped, bucket-free EPISODE identity
                                    # ("openobserve:<alert_name>/<stream>") -- the
                                    # repeat cooldown's dimension. persist-time
                                    # metadata, like source/fingerprint/host:
                                    # NULL for every source that declares no
                                    # ParsedAlert.identity (see App._cooldown_key)
        "tier": "TEXT",             # operator-defined routing tier -- persist-time
                                    # metadata; NULL when the sender supplied none
        "short_code": "TEXT",       # 6-char public link code -- persist-time; NULL
                                    # for pre-0.8.3 rows (long /alert/<key> fallback)
        "episode": "TEXT",          # stable episode identity (firing and its resolve
                                    # share it) -- persist-time; NULL when the source
                                    # declares none or for pre-0.9.0 rows
        "brief_title": "TEXT",      # the issue phrase used for the brief title
                                    # (no emoji/entity) -- delivery-time; lets a
                                    # recovery reuse the problem's title
    }
    # record_stats() may only ever touch the ones NOT already set at
    # persist() time (source/category/severity/fingerprint/host/service/
    # cooldown_key are persist()'s job) -- keeps the two write paths from
    # racing over the same columns.
    _RECORD_STATS_FIELDS = tuple(
        c for c in _STATS_COLUMNS
        if c not in ("source", "category", "severity", "fingerprint", "host", "service",
                     "cooldown_key", "tier", "short_code", "episode", "brief_title")
    )

    def __init__(self, path, clock=time.time):
        # check_same_thread=False + a lock: the nuncio is concurrent (workers) but
        # typical deployment volume is low, so a single serialized connection is
        # simplest and safe. WAL keeps readers/writers from blocking each other.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._clock = clock  # wall clock for created_at (age-based recovery)
        # Set the busy-wait pragma before the WAL mode switch below -- a mode
        # change can itself hit BUSY, so the wait needs to already be in
        # effect for that first pragma call too.
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")  # durability before ACK
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS alerts ("
            "  key TEXT PRIMARY KEY,"
            "  payload TEXT NOT NULL,"
            "  status TEXT NOT NULL,"
            "  seq INTEGER,"
            "  created_at REAL,"
            "  bundle TEXT,"         # redacted context bundle (audit trail)
            "  delivery_mode TEXT,"  # NUNCIO_MODE active when this alert was ingested
            "  raw_first_fired INTEGER DEFAULT 0"  # historical column -- see mark_delivered
            ")"
        )
        # index for created_at range scans (recent/undelivered_older_than/purge)
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at)")
        # Migration for DB files created before delivery_mode/raw_first_fired existed
        # (additive-only -- never touches existing columns/rows).
        existing_cols = {row[1] for row in self._conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if "delivery_mode" not in existing_cols:
            self._conn.execute("ALTER TABLE alerts ADD COLUMN delivery_mode TEXT")
        if "raw_first_fired" not in existing_cols:
            self._conn.execute("ALTER TABLE alerts ADD COLUMN raw_first_fired INTEGER DEFAULT 0")
        # Dashboard columns -- all additive/nullable, PRAGMA-guarded exactly
        # like the migration above so a DB file created before these columns
        # existed still opens (and is unaffected by never re-running an
        # ALTER TABLE that already applied).
        for col, coltype in self._STATS_COLUMNS.items():
            if col not in existing_cols:
                self._conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {coltype}")
        # index for fingerprint_stats' recurrence lookups -- created AFTER the
        # migration loop above so the column it indexes is guaranteed to exist
        # (a fresh CREATE TABLE doesn't include it; only the loop adds it).
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_fp ON alerts(fingerprint)")
        # index for the repeat cooldown's clock lookup (cooldown_last) -- also
        # after the migration loop, for the same reason as idx_alerts_fp.
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_cooldown ON alerts(cooldown_key)")
        # recovery-title lookup: the latest problem sharing an episode identity
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_episode ON alerts(episode)")
        # Public short-link code: unique when present, NULL allowed for rows
        # persisted before the column existed (they keep the long /alert URL).
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_short "
            "ON alerts(short_code) WHERE short_code IS NOT NULL")
        # C6: feedback/oversight table -- operator split/merge/confirm-root
        # actions recorded for auditing and for bounded rank corrections (see
        # record_feedback / feedback_corrections). Ingest-independent.
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS feedback ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  key TEXT NOT NULL,"
            "  action TEXT NOT NULL,"
            "  ref_key TEXT,"
            "  created_at REAL NOT NULL)"
        )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_feedback_dedup "
            "ON feedback(key, action, COALESCE(ref_key, ''))"
        )
        # Historical-mode migration: a DB file from before the delivery-mode
        # collapse (see mark_delivered's docstring) may still have rows stuck
        # in the old interim 'delivered_raw_pending_enrich' status -- that
        # status no longer exists as a code path, so promote any leftover row
        # straight to the terminal 'delivered_raw' rather than leaving it
        # permanently unrecognized.
        self._conn.execute(
            "UPDATE alerts SET status = 'delivered_raw' WHERE status = 'delivered_raw_pending_enrich'"
        )
        self._conn.commit()

    def set_bundle(self, key, bundle):
        """Store the REDACTED context bundle for audit/replay. Never store a
        pre-redaction bundle."""
        with self._lock:
            self._conn.execute("UPDATE alerts SET bundle = ? WHERE key = ?", (bundle, key))
            self._conn.commit()

    def get_bundle(self, key):
        with self._lock:
            row = self._conn.execute(
                "SELECT bundle FROM alerts WHERE key = ?", (key,)).fetchone()
        return row[0] if row and row[0] is not None else None

    def get_severity(self, key):
        """Best-effort severity lookup for a degraded raw-delivery path that
        has no `alert` dict handy (e.g. the maintenance/drain safety nets).
        Returns None if the key or a severity column isn't found -- the
        caller degrades to "unknown", never raises."""
        with self._lock:
            row = self._conn.execute(
                "SELECT severity FROM alerts WHERE key = ?", (key,)).fetchone()
        return row[0] if row and row[0] else None

    def get_tier(self, key):
        """The routing tier recorded at ingest, or None (unknown key or no
        tier). Best-effort lookup for the raw/drain delivery paths."""
        with self._lock:
            row = self._conn.execute(
                "SELECT tier FROM alerts WHERE key = ?", (key,)).fetchone()
        return row[0] if row and row[0] else None

    def get_meta(self, key):
        """Subject metadata recorded at ingest -- {tier, host, service,
        source, category, fingerprint, episode} (missing values are None) -- for the
        raw/drain delivery paths that have no live alert dict. Empty dict
        for an unknown key."""
        with self._lock:
            row = self._conn.execute(
                "SELECT tier, host, service, source, category, fingerprint, episode "
                "FROM alerts WHERE key = ?", (key,)).fetchone()
        if not row:
            return {}
        return dict(zip(("tier", "host", "service", "source", "category", "fingerprint", "episode"), row))

    def get_created_at(self, key):
        """Wall-clock persist() time for `key`, or None if unknown -- used by
        the engine to compute ingest->delivered latency_ms."""
        with self._lock:
            row = self._conn.execute(
                "SELECT created_at FROM alerts WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def get_short_code(self, key):
        """The public 6-char link code for `key`, or None (pre-0.8.3 row)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT short_code FROM alerts WHERE key = ?", (key,)).fetchone()
        return row[0] if row and row[0] else None

    def key_for_short_code(self, code):
        """The alert key for a public short code, or None."""
        with self._lock:
            row = self._conn.execute(
                "SELECT key FROM alerts WHERE short_code = ?", (code,)).fetchone()
        return row[0] if row else None

    def _new_short_code(self):
        """A unique 6-char code, or None after bounded retries. Called under
        self._lock; the unique index is the backstop."""
        for _ in range(8):
            code = secrets.choice(SHORT_CODE_FIRST) + "".join(
                secrets.choice(SHORT_CODE_ALPHABET) for _ in range(SHORT_CODE_LEN - 1))
            row = self._conn.execute(
                "SELECT 1 FROM alerts WHERE short_code = ?", (code,)).fetchone()
            if not row:
                return code
        return None

    def record_stats(self, key, **fields):
        """Best-effort partial update of the dashboard columns for one
        alert. Only the whitelisted
        `_RECORD_STATS_FIELDS` may be written (a typo'd/unknown field name
        raises immediately -- a programming error, not a runtime one, so it
        is NOT swallowed here; the ENGINE is responsible for wrapping this
        call so a failure here can never break delivery -- see
        `Engine._record_stats`). A no-op (no query at all) when no fields
        are given."""
        unknown = set(fields) - set(self._RECORD_STATS_FIELDS)
        if unknown:
            raise ValueError(f"record_stats: unknown field(s) {sorted(unknown)}")
        if not fields:
            return
        set_clause = ", ".join(f"{k} = ?" for k in fields)
        values = list(fields.values()) + [key]
        with self._lock:
            self._conn.execute(f"UPDATE alerts SET {set_clause} WHERE key = ?", values)
            self._conn.commit()

    # --- dashboard read paths -- all pure reads, no mutation, safe to call
    # from GET handlers concurrently with ingest. ---

    _ROW_COLS = (
        "key", "payload", "status", "created_at", "source", "category",
        "severity", "fingerprint", "outcome", "fail_stage", "latency_ms", "llm_ms",
        "tokens_in", "tokens_out", "redaction_count", "bundle_bytes",
        "delivery_mode", "raw_first_fired", "assist_status", "host", "service",
        "enrich_format", "cooldown_key", "tier", "brief_title",
    )

    def status_counts(self):
        """{status: count} across ALL rows (all-time, restart-surviving) --
        backs /stats.json `totals`."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) FROM alerts GROUP BY status").fetchall()
        return {s: n for s, n in rows}

    def count_all(self):
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()
        return row[0] if row else 0

    def rows_since(self, since):
        """Every column the dashboard needs, for rows created_at >= `since`,
        as plain dicts -- feeds /stats.json's windowed aggregates. Typical
        alert volume (<10^3/day) makes pulling the window into Python and
        aggregating there (rather than SQL window functions -- sqlite has no
        native percentile) the simpler, more portable choice."""
        cols = ", ".join(self._ROW_COLS)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {cols} FROM alerts WHERE created_at >= ? ORDER BY created_at",
                (since,),
            ).fetchall()
        return [dict(zip(self._ROW_COLS, r)) for r in rows]

    def recent_rows(self, limit=50, source=None, outcome=None):
        """Newest-first rows for GET /alerts.json, with optional
        source/outcome filters. Excludes synthetic canaries (same
        convention as recent()). Includes `payload` (the raw text) but NOT
        `bundle`/`enrichment` (those are the drill-down's job, get_alert_detail
        below) -- `payload` is already REDACTED at ingest (server.py redacts
        before persist()), so exposing it here can never leak a secret (rule 1)."""
        cols = ", ".join(self._ROW_COLS)
        query = f"SELECT {cols} FROM alerts WHERE key NOT LIKE ?"
        params = [CANARY_PREFIX + "%"]
        if source:
            query += " AND source = ?"
            params.append(source)
        if outcome:
            query += " AND outcome = ?"
            params.append(outcome)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [dict(zip(self._ROW_COLS, r)) for r in rows]

    def get_alert_detail(self, key):
        """Full row (incl. bundle + enrichment text) for GET /alert/<key> --
        the transparency drill-down. Both `bundle` and `enrichment` are only
        ever written from already-REDACTED text (set_bundle()'s docstring/
        callers; engine only records the post-redaction enrichment string --
        rule 1), so this is safe to render verbatim."""
        cols = self._ROW_COLS + ("bundle", "enrichment", "assist_insight")
        col_sql = ", ".join(cols)
        with self._lock:
            row = self._conn.execute(
                f"SELECT {col_sql} FROM alerts WHERE key = ?", (key,)).fetchone()
        return dict(zip(cols, row)) if row else None

    def persist(self, key, payload, mode=None, source=None, category=None, severity=None,
                fingerprint=None, host=None, service=None, cooldown_key=None, tier=None,
                episode=None):
        """Persist a new alert. Returns True if newly stored, False if the key
        already exists (duplicate — original is left untouched). `mode` is
        the NUNCIO_MODE active at ingest time, recorded for dashboard/audit
        use -- optional, defaults to None for callers that don't track it.
        `source`/`category`/`severity`/`fingerprint`/`host`/`service`/
        `cooldown_key` are the alert's own metadata, known at ingest time --
        recorded here (not via record_stats()) so even a load-shed row that
        the engine never sees still shows up correctly on the dashboard's
        by-source/by-category/by-severity/by-subject breakdowns (and is
        findable by `fingerprint_stats` / `cooldown_last`). All optional,
        default None: `cooldown_key` is NULL for every source that declares
        no ParsedAlert.identity. A 6-char `short_code` is generated here for
        the public link; NULL is allowed if every attempt collides.
        """
        with self._lock:
            for _ in range(6):
                short_code = self._new_short_code()
                try:
                    cur = self._conn.execute(
                        "INSERT INTO alerts "
                        "(key, payload, status, seq, created_at, delivery_mode, source, category, severity, "
                        " fingerprint, host, service, cooldown_key, tier, episode, short_code) "
                        "VALUES (?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM alerts), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(key) DO NOTHING",
                        (key, payload, _STATUS_RECEIVED, self._clock(), mode, source, category,
                         severity, fingerprint, host, service, cooldown_key, tier, episode, short_code),
                    )
                    self._conn.commit()
                    return cur.rowcount == 1
                except sqlite3.IntegrityError:
                    # A short_code unique collision (the key conflict is
                    # handled by ON CONFLICT(key)); retry with a new code.
                    self._conn.rollback()
                    continue
            # Last resort: persist without a code rather than lose the alert.
            cur = self._conn.execute(
                "INSERT INTO alerts "
                "(key, payload, status, seq, created_at, delivery_mode, source, category, severity, "
                " fingerprint, host, service, cooldown_key, tier, episode, short_code) "
                "VALUES (?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM alerts), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) "
                "ON CONFLICT(key) DO NOTHING",
                (key, payload, _STATUS_RECEIVED, self._clock(), mode, source, category, severity,
                 fingerprint, host, service, cooldown_key, tier, episode),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def fingerprint_stats(self, fp, window_s, now=None):
        """(count, first_seen) for alerts sharing fingerprint `fp` within the
        backward window `[now-window_s, now]`, excluding synthetic canaries.
        `count` includes the current alert if it's already persisted (so the
        SECOND occurrence of a signature reads count=2). `first_seen` is the
        earliest `created_at` in that window, or None if `count` is 0.
        `now` defaults to wall-clock time."""
        now = self._clock() if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*), MIN(created_at) FROM alerts "
                "WHERE fingerprint = ? AND created_at >= ? AND key NOT LIKE ?",
                (fp, now - window_s, CANARY_PREFIX + "%"),
            ).fetchone()
        count = row[0] if row else 0
        first_seen = row[1] if row and row[1] is not None else None
        return count, first_seen

    def service_day_rows(self, since, limit=20000):
        """[(service, severity, created_at, fingerprint)] for rows created at
        or after `since` (epoch), newest first, bounded by `limit` -- the
        input to nuncio.topology's learned-edge computation. Severity
        filtering happens in the caller (this stays a dumb bounded scan).
        Never raises (returns []), like every other read path here."""
        try:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT service, severity, created_at, fingerprint FROM alerts "
                    "WHERE created_at >= ? AND key NOT LIKE ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (since, CANARY_PREFIX + "%", max(1, int(limit))),
                ).fetchall()
            return [(s, sev, ts, fp) for s, sev, ts, fp in rows]
        except Exception:
            return []

    # --- C6 feedback / oversight --------------------------------------------

    _FEEDBACK_ACTIONS = frozenset(("confirm_root", "split", "merge"))

    def record_feedback(self, key, action, ref_key=None, now=None):
        """Record one operator feedback action on an alert. `key`/`ref_key`
        must reference persisted alert keys (both are resolved to their
        subject services for pair corrections -- a nonexistent key is
        refused, so a typo can never silently no-op). `action` in
        {confirm_root, split, merge}; a duplicate (same key+action+ref)
        is a no-op returning False. Never raises (returns False on any
        failure -- feedback is oversight, never a delivery dependency)."""
        try:
            if action not in self._FEEDBACK_ACTIONS:
                return False
            now = self._clock() if now is None else now
            with self._lock:
                row = self._conn.execute(
                    "SELECT 1 FROM alerts WHERE key = ?", (key,)).fetchone()
                if row is None:
                    return False
                if ref_key is not None:
                    rrow = self._conn.execute(
                        "SELECT 1 FROM alerts WHERE key = ?", (ref_key,)).fetchone()
                    if rrow is None:
                        return False
                cur = self._conn.execute(
                    "INSERT OR IGNORE INTO feedback (key, action, ref_key, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (key, action, ref_key, now),
                )
                self._conn.commit()
                return cur.rowcount == 1
        except Exception:
            return False

    def feedback_summary(self):
        """{"total": n, "by_action": {...}} -- dashboard transparency. Never
        raises (zeros on failure)."""
        try:
            with self._lock:
                total = self._conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
                rows = self._conn.execute(
                    "SELECT action, COUNT(*) FROM feedback GROUP BY action").fetchall()
            return {"total": int(total or 0),
                    "by_action": {a: int(n) for a, n in rows}}
        except Exception:
            return {"total": 0, "by_action": {}}

    def feedback_corrections(self, now=None):
        """{(service_a, service_b): signed_bump} for correlation ranking.
        `split` action on (key, ref_key) votes AGAINST those two subjects
        co-ranking; `merge` votes FOR; `confirm_root` records a single
        alert's importance but defines no pair. Bounded guardrails: each
        pair's net bump is clamped to ±1.0 (a hundred split clicks can't
        override the causal gate -- this is a tiebreaker within gated rows,
        applied by rank_correlated's `corrections` param), and pairs only
        exist where both subjects have a real service. Returns {} on any
        failure (feedback is best-effort by construction)."""
        try:
            cutoff = (self._clock() if now is None else now) - 180 * 86400
            pairs = {}
            with self._lock:
                rows = self._conn.execute(
                    "SELECT f.action, a.service, r.service "
                    "FROM feedback f "
                    "JOIN alerts a ON a.key = f.key "
                    "JOIN alerts r ON r.key = f.ref_key "
                    "WHERE f.created_at >= ? AND f.ref_key IS NOT NULL "
                    "AND f.action IN ('split', 'merge')",
                    (cutoff,)).fetchall()
                for action, a_svc, r_svc in rows:
                    sa = _norm_feedback_service(a_svc)
                    sb = _norm_feedback_service(r_svc)
                    if not sa or not sb or sa == sb:
                        continue
                    pair = tuple(sorted((sa, sb)))
                    inc = 1.0 if action == "merge" else -1.0
                    pairs[pair] = min(1.0, max(-1.0, pairs.get(pair, 0.0) + inc))
            return pairs
        except Exception:
            return {}


    def past_incidents(self, fp, limit=3, now=None):
        """C5: previously-RESOLVED instances of this fingerprint, newest
        first, bounded -- the RAG source for "## Similar past incidents".
        Returns [(created_at, status, enrichment_first_line, payload_first_line)].
        Only terminal delivered rows (enriched/raw) qualify (a never-finished
        'received' row is not a past incident); `enrichment`/`payload` are
        already-redacted at rest (rule 1), so this is safe for both trust
        tiers. Never raises (returns [])."""
        try:
            limit = max(1, min(int(limit or 3), 10))
            now = self._clock() if now is None else now
            with self._lock:
                rows = self._conn.execute(
                    "SELECT created_at, status, enrichment, payload FROM alerts "
                    "WHERE fingerprint = ? AND status LIKE 'delivered_%' "
                    "AND key NOT LIKE ? AND created_at < ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (fp, CANARY_PREFIX + "%", now, limit),
                ).fetchall()
            out = []
            for created, status, enrichment, payload in rows:
                enrich = (enrichment or "").strip()
                pay = (payload or "").strip()
                first = next((ln.strip() for ln in enrich.splitlines() if ln.strip()), None)
                if first is None:
                    first = next((ln.strip() for ln in pay.splitlines() if ln.strip()), "") or "(no detail)"
                out.append((created, status or "delivered", first[:200], pay[:160]))
            return out
        except Exception:
            return []

    def fingerprint_deliveries(self, fp, window_s, now=None):
        """(created_at, severity) for DELIVERED rows sharing fingerprint
        `fp` within the backward window `[now-window_s, now]`, oldest
        first -- the flap-suppression feature's per-fingerprint delivery
        history (see nuncio.engine.Engine._flap_decision).

        "Delivered" means `outcome` is 'enriched' or 'raw' -- a row that
        hasn't been delivered yet (outcome NULL, still queued/in-flight) or
        that was itself a flap-suppressed repeat ('suppressed_flap') is
        excluded: a suppressed row was never actually a distinct
        problem/ok delivery, so it must not feed back into future
        flap-cycle counting. `now` defaults to wall-clock time."""
        now = self._clock() if now is None else now
        with self._lock:
            rows = self._conn.execute(
                "SELECT created_at, severity FROM alerts "
                "WHERE fingerprint = ? AND created_at >= ? AND created_at <= ? "
                "AND outcome IN ('enriched', 'raw') AND key NOT LIKE ? "
                "ORDER BY created_at ASC",
                (fp, now - window_s, now, CANARY_PREFIX + "%"),
            ).fetchall()
        return [(r[0], r[1]) for r in rows]

    def set_brief_title(self, key, title):
        """Record the issue phrase used for this row's brief title (no
        emoji/entity). Best-effort: the caller wraps store failures so they
        can never block delivery. Empty values are stored as NULL."""
        title = str(title or "").strip() or None
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET brief_title = ? WHERE key = ?", (title, key))
            self._conn.commit()

    def get_episode_title(self, episode, source, window_s=172800, before=None):
        """The newest delivered problem's brief-title phrase for `episode`,
        or "". Used to give a recovery the same issue context as its firing;
        `severity <> 'ok'` excludes recoveries, and the window bounds stale
        reuse. Never raises to the caller's control flow -- an empty result
        simply means the model/seed fallback is used."""
        try:
            episode = str(episode or "").strip()
            source = str(source or "").strip()
            if not episode or not source:
                return ""
            now = self._clock() if before is None else before
            with self._lock:
                row = self._conn.execute(
                    "SELECT brief_title FROM alerts "
                    "WHERE episode = ? AND source = ? AND severity <> 'ok' "
                    "AND outcome IN ('enriched', 'raw') "
                    "AND brief_title IS NOT NULL AND brief_title <> '' "
                    "AND created_at < ? AND created_at >= ? "
                    "ORDER BY created_at DESC LIMIT 1",
                    (episode, source, now, now - float(window_s)),
                ).fetchone()
            return str(row[0]) if row and row[0] else ""
        except Exception:
            return ""

    def cooldown_last(self, cooldown_key, exclude_key=None):
        """created_at of the NEWEST cell sharing the repeat-cooldown identity
        `cooldown_key` that was NOT itself suppressed by the cooldown, or None
        when the identity has never been let through.

        This is the repeat cooldown's clock (see App._maybe_cooldown), and it is
        deliberately anchored at INGEST, not at delivery: the row that passed
        the gate is the clock whether it is still queued, in flight, or already
        delivered. Anchoring on `outcome` instead would let a repeat through
        whenever it arrived before the previous one finished delivering
        (batches, load-shed rows, a slow LLM leg), which is precisely the
        repeat storm this exists to bound.

        `exclude_key` is the row currently being decided -- it is ALREADY
        persisted when the gate runs, so it must be excluded or the first
        alert of every identity would suppress itself. Canary keys never carry
        a cooldown_key, so they cannot pollute this.

        Wall-clock `created_at` (Store._clock) throughout -- never pass a
        monotonic App clock here."""
        sql = ("SELECT MAX(created_at) FROM alerts "
               "WHERE cooldown_key = ? AND status <> 'delivered_suppressed_cooldown'")
        params = [cooldown_key]
        if exclude_key is not None:
            sql += " AND key <> ?"
            params.append(exclude_key)
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
        return row[0] if row and row[0] is not None else None

    def cooldown_last_entry(self, cooldown_key, exclude_key=None):
        """(created_at, severity) of the NEWEST non-suppressed cell sharing
        `cooldown_key`, or None. Same selection as `cooldown_last`, plus the
        row's severity so the cooldown can tell a recovery from a firing."""
        sql = ("SELECT created_at, severity FROM alerts "
               "WHERE cooldown_key = ? AND status <> 'delivered_suppressed_cooldown'")
        params = [cooldown_key]
        if exclude_key is not None:
            sql += " AND key <> ?"
            params.append(exclude_key)
        sql += " ORDER BY created_at DESC, seq DESC LIMIT 1"
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
        return (row[0], row[1]) if row else None

    def claim_assist(self, key):
        """Atomic CAS claim of `key` for the assist worker, moving
        `assist_status` to `'in_flight'` -- but ONLY if it is still
        `'deferred'` or unset (`NULL`). Returns True iff THIS call performed
        the transition; False means some other path (the orphan sweep, a
        duplicate/late worker item) already moved the row past that point
        (`'in_flight'`/`'failed'`/`'done'`/`'skipped'`), so the caller must
        not send the rich leg again.

        The `NULL` arm exists because the submit-time
        `record_stats(key, assist_status="deferred")` write in
        `Engine._deliver_enriched` is best-effort and can fail (status stays
        `NULL`) without losing the alert -- this lets the worker still claim
        and deliver that row instead of silently dropping the rich leg (see
        `nuncio.assist.AssistTrack._process_item`).

        Single UPDATE with a WHERE guard, executed under `self._lock`
        alongside every other store call, so this is race-free against any
        concurrent caller (worker thread vs. the maintenance-thread sweep)."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET assist_status = 'in_flight' "
                "WHERE key = ? AND (assist_status = 'deferred' OR assist_status IS NULL)",
                (key,),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def claim_assist_for_sweep(self, key):
        """Atomic CAS claim of `key` for the restart/orphan sweep, moving
        `assist_status` from `'deferred'` straight to the terminal
        `'failed'` (mark-before-send, so a crash before the send below can
        never re-sweep this row -- see
        `nuncio.assist.AssistTrack.sweep_orphans`'s docstring). Returns True
        iff THIS call performed the transition; False means the row is no
        longer `'deferred'` (e.g. a worker already claimed it via
        `claim_assist` above), in which case the sweep must NOT deliver a
        second rich leg for it.

        Deliberately does NOT accept the `NULL` arm `claim_assist` does --
        the sweep only ever operates on rows its own
        `deferred_assist_older_than` query already selected as
        `'deferred'`; a `NULL` row was never deferred in the first place and
        is the worker's problem, not the sweep's."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET assist_status = 'failed' "
                "WHERE key = ? AND assist_status = 'deferred'",
                (key,),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def get_assist_status(self, key):
        """Best-effort current `assist_status` for `key`, or None if the key
        or the field is unset -- used by the assist worker's race guard
        against the restart/orphan sweep (see nuncio.assist.AssistTrack)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT assist_status FROM alerts WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def deferred_assist_older_than(self, cutoff):
        """(key, payload, severity, enrichment) for rows still stuck at
        `assist_status = 'deferred'` and created before `cutoff` (epoch) --
        the restart/orphan safety net for the assist plane's rich-delivery
        leg (see nuncio.assist.AssistTrack.sweep_orphans)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key, payload, severity, enrichment FROM alerts "
                "WHERE assist_status = 'deferred' AND created_at < ? ORDER BY seq",
                (cutoff,),
            ).fetchall()
        return [tuple(r) for r in rows]

    def undelivered_older_than(self, cutoff, limit=None):
        """(key, payload) for undelivered rows created before `cutoff` (epoch),
        oldest first — the age-based safety net for stuck/queued-past-deadline
        alerts. `limit` (None = unlimited) bounds a single sweep pass -- the
        maintenance loop uses a bounded limit so one pass with a huge backlog
        can't starve its other per-pass duties (assist sweep, purge)."""
        sql = "SELECT key, payload FROM alerts WHERE status = ? AND created_at < ? ORDER BY seq"
        params = [_STATUS_RECEIVED, cutoff]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [(k, p) for k, p in rows]

    # Terminal statuses this store knows about:
    #   delivered_enriched - single-message enriched success
    #   delivered_raw      - raw-only, terminal (enriched-mode fallback, or a
    #                         plain bypass delivery)
    # `delivery_mode`/`raw_first_fired` remain as columns (with their
    # ALTER TABLE migrations) purely for historical/audit continuity with
    # rows written before the delivery-mode collapse; nothing in this build
    # writes to `raw_first_fired` anymore.
    # "suppressed_flap" (Batch 2 item G) / "suppressed_cooldown": a suppressed
    # repeat is a TERMINAL state -- persisted and auditable, but never
    # delivered and never eligible for the maintenance safety net's raw
    # fallback (it must not be picked up by undelivered_older_than, which only
    # selects status == 'received'). Both are reaped by purge_delivered's
    # LIKE 'delivered_%'.
    _MARK_MODES = ("enriched", "raw", "suppressed_flap", "suppressed_cooldown")

    def mark_suppressed_cooldown(self, key):
        """Terminal CAS for a repeat suppressed by the delivery-side repeat
        cooldown: status -> 'delivered_suppressed_cooldown'.

        Same shape/contract as mark_digested: CAS from 'received' only, so a
        row the worker or the maintenance sweep already moved on is left
        untouched and the caller falls through to the normal path. Terminal and
        auditable -- invisible to undelivered()/undelivered_older_than (both
        select only 'received') and reaped by purge_delivered.

        The suppression is countable after a restart because it lives in the
        row (cooldown_key + this status + the outcome the caller records); the
        process-lifetime nuncio_suppressed_cooldown_total only covers the
        current run."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status = 'delivered_suppressed_cooldown' "
                "WHERE key = ? AND status = 'received'",
                (key,),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def mark_digested(self, key):
        """Fold one alert into its digest window: status -> 'delivered_digested'.

        Terminal and auditable like 'suppressed_flap' (never delivered
        individually, invisible to undelivered_older_than which only selects
        status == 'received', reaped by purge_delivered's LIKE 'delivered_%').
        CAS from 'received' only -- returns False when the row already moved
        on (maintenance/worker won the race), in which case the caller must
        fall through to the normal path rather than silently dropping it."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status = 'delivered_digested' "
                "WHERE key = ? AND status = 'received'",
                (key,),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def mark_delivered(self, key, mode):
        """mode in _MARK_MODES -> status delivered_<mode>."""
        if mode not in self._MARK_MODES:
            raise ValueError(f"invalid delivery mode: {mode!r}")
        status = f"delivered_{mode}"
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE key = ?",
                (status, key),
            )
            self._conn.commit()

    def get_status(self, key):
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM alerts WHERE key = ?", (key,)
            ).fetchone()
        return row[0] if row else None

    def get_delivery_mode(self, key):
        """The NUNCIO_MODE recorded at persist() time for this alert."""
        with self._lock:
            row = self._conn.execute(
                "SELECT delivery_mode FROM alerts WHERE key = ?", (key,)
            ).fetchone()
        return row[0] if row else None

    def get_payload(self, key):
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM alerts WHERE key = ?", (key,)
            ).fetchone()
        return row[0] if row else None

    def undelivered(self):
        """(key, payload) for every alert not yet delivered, oldest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key, payload FROM alerts WHERE status = ? ORDER BY seq",
                (_STATUS_RECEIVED,),
            ).fetchall()
        return [(k, p) for k, p in rows]

    def recent(self, before, window_s, exclude_key=None, limit=20):
        """(key, payload, created_at, source, category, severity, fingerprint,
        host, service) for alerts received in [before-window_s, before),
        excluding `exclude_key`, newest-first-capped to `limit`, returned
        oldest-first. Backward-only — at enrichment time the future hasn't
        happened. `host`/`service` are the persist()-time subject metadata
        (see nuncio/server.py's persist call site) -- `nuncio.correlate`'s
        gate matches on these columns directly rather than regexing the
        rendered summary text."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key, payload, created_at, source, category, severity, fingerprint, "
                "host, service FROM alerts "
                "WHERE created_at >= ? AND created_at < ? AND key IS NOT ? "
                "AND key NOT LIKE ? "  # synthetic canaries never pollute correlation
                "ORDER BY created_at DESC LIMIT ?",
                (before - window_s, before, exclude_key, CANARY_PREFIX + "%", limit),
            ).fetchall()
        return list(reversed([tuple(r) for r in rows]))

    def purge_delivered(self, cutoff):
        """Delete delivered rows created before `cutoff` (epoch). Keeps the store
        (and the seq MAX subquery) bounded. Returns rows removed."""
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM alerts WHERE status LIKE 'delivered_%' AND created_at < ?",
                (cutoff,),
            )
            self._conn.commit()
            return cur.rowcount

    def purge_stale_received(self, cutoff):
        """Delete rows still at status='received' (never delivered, never
        marked delivered) created before `cutoff` (epoch). A row this old
        that's still 'received' has already been through every retry the
        maintenance sweep offers and never succeeded -- it's a permanently
        poisoned/dead-letter row, not a legitimately in-flight one. Returns
        rows removed."""
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM alerts WHERE status = ? AND created_at < ?",
                (_STATUS_RECEIVED, cutoff),
            )
            self._conn.commit()
            return cur.rowcount

    def wal_checkpoint(self):
        """Force a WAL checkpoint (TRUNCATE mode -- resets the WAL file to
        zero bytes after copying its contents back into the main db file).
        SQLite auto-checkpoints periodically, but a busy long-running writer
        can let the WAL file grow unbounded between auto-checkpoints; the
        maintenance loop calls this periodically as a backstop."""
        with self._lock:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self):
        with self._lock:
            self._conn.close()


def _norm_feedback_service(value):
    """Placeholder-guarded lowercase service identity for feedback pairs
    (same posture as correlate._norm)."""
    try:
        v = str(value or "").strip()
    except Exception:
        return None
    if v and v != "-" and any(c.isalnum() for c in v):
        return v.lower()
    return None
