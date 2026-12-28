"""SQLite data layer for the SecureChat blind relay.

INVARIANT: this server stores ONLY ciphertext, public key bundles, and opaque
blob metadata. There is NO plaintext/body column anywhere, and there is no
decrypt code path. Message content lives exclusively in `messages.sealed` as a
JSON map of userId -> base64url sealed copy of the canonical payload bytes.

All SQL is parameterized (amendment B11) — no string-formatted queries.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path


class NotAMember(PermissionError):
    """Raised when a requester is not a member of the conversation they ask for.

    Subclasses PermissionError so callers can catch either; the API layer (Task
    2.5) maps this to an HTTP 403.
    """


class SendBlocked(Exception):
    """Raised by the atomic message-insert when the sender has a pending (unconfirmed)
    key rotation at INSERT time (Finding F4 — closes the check-then-insert race so a
    send can never slip past a just-created pending row). The API layer maps it to
    the same 409 the pre-check returns."""


# --- Schema (spec §6) ---------------------------------------------------------
# Ciphertext-only. `messages` has no body/plaintext column. UNIQUE(conv_id, seq)
# stops the server from being tricked into duplicate per-conversation sequences.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id       TEXT PRIMARY KEY,
    tailnet_login TEXT,
    display_name  TEXT,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS identity (
    user_id         TEXT PRIMARY KEY REFERENCES users(user_id),
    x25519_pub      TEXT NOT NULL,
    ed25519_pub     TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    wrapped_privkeys BLOB NOT NULL,
    kdf_salt        TEXT NOT NULL,
    kdf_ops         INTEGER NOT NULL,
    kdf_mem         INTEGER NOT NULL,
    kdf_alg         INTEGER NOT NULL,
    -- The libsodium secretbox nonce that wraps `wrapped_privkeys`. NOT secret
    -- (secretbox nonces are public) and stored OPAQUELY as the client's base64url
    -- string — never decoded. The browser REQUIRES it to unwrap on a 2nd device
    -- (roaming login); without it crypto_secretbox_open_easy cannot run.
    kdf_nonce       TEXT NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS conversations (
    conv_id  TEXT PRIMARY KEY,
    member_a TEXT NOT NULL,
    member_b TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    msg_id         TEXT PRIMARY KEY,
    conv_id        TEXT NOT NULL REFERENCES conversations(conv_id),
    sender_id      TEXT NOT NULL,
    sender_key_id  TEXT NOT NULL,   -- base64url keyId of the sender's signing key
    seq            INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    sealed         TEXT NOT NULL,   -- JSON: userId -> base64url ciphertext
    signature      TEXT NOT NULL,   -- base64url Ed25519 detached signature
    has_attachment INTEGER NOT NULL DEFAULT 0,
    UNIQUE(conv_id, seq)
);

CREATE TABLE IF NOT EXISTS blobs (
    blob_id    TEXT PRIMARY KEY,
    conv_id    TEXT NOT NULL REFERENCES conversations(conv_id),
    owner_id   TEXT NOT NULL,
    size       INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    path       TEXT NOT NULL
);

-- Append-only key history (amendment B9 / spec C3, H4). One row per key a user
-- has ever pinned: the initial key from `identity/init` plus each rotation. Rows
-- are NEVER edited except for the `status` lifecycle (active -> superseded /
-- pending -> active|superseded|cancelled). `status` is one of:
--   'active'     — the currently-pinned, confirmed key,
--   'pending'    — a rotation accepted (old-key-signed) but NOT yet confirmed
--                  out of band; sends are BLOCKED while any pending row exists,
--   'superseded' — a key replaced by a newer confirmed one,
--   'cancelled'  — a pending rotation that was abandoned when a DIFFERENT pending
--                  rotation got confirmed (so the account never stays send-blocked).
-- A pending row also carries the FULL new bundle (x25519 box key + the opaque
-- wrapped private blob + KDF params) so confirm can promote the WHOLE identity,
-- not just the sign key — otherwise peers seal to a stale box key and roaming
-- login pulls a wrapped blob that no longer matches. These columns are NULL for
-- the initial 'active' pin (the bundle already lives in `identity`). The wrapped
-- blob stays an opaque BLOB the server can never open (blind relay).
-- The monotonically-increasing rowid gives a stable append order.
CREATE TABLE IF NOT EXISTS key_history (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          TEXT NOT NULL REFERENCES users(user_id),
    key_id           TEXT NOT NULL,
    ed25519_pub      TEXT NOT NULL,
    status           TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    x25519_pub       TEXT,
    wrapped_privkeys BLOB,
    kdf_salt         TEXT,
    kdf_ops          INTEGER,
    kdf_mem          INTEGER,
    kdf_alg          INTEGER,
    -- The pending rotation's secretbox nonce (opaque base64url, never decoded).
    -- NULLABLE like the other rotation-bundle columns above: it is NULL for the
    -- initial 'active' pin (the nonce already lives in `identity`) and carried on
    -- a 'pending' rotation so confirm can promote it into `identity`.
    kdf_nonce        TEXT
);
"""


class Db:
    """Thin wrapper over stdlib sqlite3 for the ciphertext-only data model."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        # WAL (Task 2.8 / carried 2.5/2.6 note): under FastAPI's threadpool the
        # server runs concurrent reads alongside writes (a GET while a POST inserts,
        # the blob quota txn on a dedicated connection, etc.). WAL gives readers a
        # consistent snapshot without blocking the writer (and vice-versa), unlike
        # the default rollback journal where a writer blocks all readers. It is a
        # persistent, database-level setting: setting it on this first connection
        # makes every later connection (incl. `_atomic_conn`) inherit it. An
        # in-memory DB (':memory:') silently keeps its own journal mode — harmless,
        # since there is no cross-connection concurrency to coordinate there.
        #
        # Concurrency note (Codex review): this SHARED connection (opened
        # check_same_thread=False) is what the simple per-request reads AND the
        # simple writes (insert_message / upsert_identity / append_key_history) use
        # across threadpool threads; the stdlib sqlite3 module serializes statements
        # on a single connection via its own lock, so those are safe but serialized.
        # Only the read-modify-write paths that need a true isolated transaction
        # (blob quota reservation, GC sweep) use a DEDICATED `_atomic_conn` with an
        # explicit BEGIN IMMEDIATE — SQLite's file lock serializes THOSE against
        # every writer. A future optimization (per-request/per-thread connections)
        # is a separate concurrency task; Task 2.8 only enables WAL.
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            # Some exotic VFS/filesystems refuse WAL; fall back to the default
            # journal rather than failing to open the DB. Correctness is unchanged
            # (the explicit BEGIN IMMEDIATE txns still serialize writers); only the
            # read/write concurrency benefit is lost.
            pass

    def _atomic_conn(self) -> sqlite3.Connection:
        """Open a DEDICATED short-lived connection in autocommit mode for an
        explicit `BEGIN IMMEDIATE` transaction.

        The blob quota-reservation and GC sweeps need a serialized read+write
        transaction. Running that on the shared `self._conn` is unsafe: that one
        connection (opened `check_same_thread=False`) may have an UNRELATED implicit
        transaction open from a concurrent request, and a fresh `BEGIN` there would
        either error or trample it. A separate connection gives an independent
        transaction; SQLite's own file lock (acquired up front by BEGIN IMMEDIATE)
        serializes it against every other writer — including `self._conn` — so two
        uploads / a GC sweep / a message insert cannot interleave. `isolation_level
        =None` puts the new connection in autocommit so WE drive BEGIN/COMMIT
        explicitly with no driver-injected transaction to fight.
        """
        conn = sqlite3.connect(self.path, isolation_level=None, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    # -- lifecycle -------------------------------------------------------------
    def close(self) -> None:
        """Close the underlying connection. The route/WS layers (Tasks 2.7/2.8)
        want deterministic teardown rather than relying on GC."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Db:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- schema ----------------------------------------------------------------
    def init_schema(self) -> None:
        with self._lock:
            with self._conn:
                self._conn.executescript(_SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Apply additive, idempotent migrations a bare `_SCHEMA` cannot do.

        `CREATE TABLE IF NOT EXISTS` never alters an EXISTING table, so a DB
        created by an earlier build keeps its old column set. `sender_key_id` was
        added to `messages` later (Finding 1); add it in place when missing so the
        insert/select paths work on a pre-existing DB. The wrapped-secretbox
        `kdf_nonce` was added to `identity` + `key_history` later (roaming-login
        fix); add it in place when missing so roaming login works on a pre-existing
        DB. Additive only — no data is dropped or rewritten, and re-running is a
        no-op.
        """
        msg_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(messages)").fetchall()
        }
        if "sender_key_id" not in msg_cols:
            # SQLite requires a DEFAULT for a NOT NULL column added to a table that
            # may hold rows. Legacy messages predate per-message key ids; mark them
            # with an empty sentinel so a recipient treats them as un-pinnable
            # (it then falls back to the currently-pinned bundle) rather than
            # silently mis-attributing them to today's key.
            with self._conn:
                self._conn.execute(
                    "ALTER TABLE messages ADD COLUMN sender_key_id TEXT NOT NULL DEFAULT ''"
                )

        # `identity.kdf_nonce` (NOT NULL in _SCHEMA): SQLite cannot ADD a NOT NULL
        # column without a DEFAULT to a table that may hold rows. A legacy identity
        # predates the wrapped nonce, so seed it with an empty sentinel — that row's
        # wrapped blob is un-unwrappable until the user re-uploads (re-init/rotate),
        # which is strictly better than the crash a NOT-NULL-with-no-default ALTER
        # would cause, and no worse than today's broken roaming.
        id_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(identity)").fetchall()
        }
        if "kdf_nonce" not in id_cols:
            with self._conn:
                self._conn.execute(
                    "ALTER TABLE identity ADD COLUMN kdf_nonce TEXT NOT NULL DEFAULT ''"
                )

        # `key_history.kdf_nonce` is NULLABLE (like the other rotation-bundle
        # columns), so a plain ADD COLUMN suffices — legacy rows get NULL.
        kh_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(key_history)").fetchall()
        }
        if "kdf_nonce" not in kh_cols:
            with self._conn:
                self._conn.execute(
                    "ALTER TABLE key_history ADD COLUMN kdf_nonce TEXT"
                )

        # Finding F4: a DB-level guard so two pending rotations can never coexist for
        # one user (and a send cannot slip past a just-created pending row, since the
        # send-block reads the same 'pending' state). A PARTIAL UNIQUE INDEX over
        # user_id WHERE status='pending' lets sqlite enforce "at most one pending row
        # per user" atomically inside the INSERT — so a second append_key_history
        # (pending) raises IntegrityError instead of racing past a separate
        # has_pending_rotation() check. IF NOT EXISTS makes it idempotent; it is
        # additive and never rewrites a row. (Created AFTER the legacy-nonce cancel
        # below would also work, but creating it here is safe: existing data can hold
        # at most one pending per user already in practice; if a legacy DB somehow
        # held two, the cancel sweep below runs only on NULL-nonce rows. To be fully
        # safe against a pre-existing duplicate, we create the index AFTER the sweep.)
        # (Index creation is placed after the cancel sweep — see below.)

        # A rotation that was already PENDING before this upgrade has a NULL
        # kdf_nonce (it was accepted before the column existed). Confirming it would
        # try to write NULL into identity.kdf_nonce (NOT NULL) -> IntegrityError,
        # leaving the account permanently send-blocked with no recovery path (Codex
        # review finding 1). CANCEL those legacy pending rows so the user can submit
        # a fresh rotation that carries a nonce — same recovery posture as before
        # this fix existed. Run this UNCONDITIONALLY (not only in the ADD-COLUMN
        # branch) so it ALSO self-heals a DB that already has the column from an
        # interim add-column-only build or an interrupted migration (Codex review
        # finding 2). It is idempotent (a no-op once no such row remains) and can
        # NEVER cancel a legitimate post-upgrade pending row: the API always passes
        # the nonce (api.py identity_rotate) and append_key_history rejects a
        # pending row without one, so a non-NULL nonce is guaranteed on new pendings.
        with self._conn:
            self._conn.execute(
                "UPDATE key_history SET status = 'cancelled' "
                "WHERE status = 'pending' AND kdf_nonce IS NULL"
            )

        # Finding F4: enforce "at most one pending key_history row per user" at the
        # DB layer. A legacy/interim build could have left MORE THAN ONE pending row
        # per user (e.g. with non-NULL nonces, which the cancel sweep above does not
        # touch); creating the unique index over that state would raise. So FIRST
        # demote any extras — keep the NEWEST pending row per user (highest id, the
        # one a confirm would target), cancel the rest — then create the index.
        # Idempotent: a no-op once each user has at most one pending row.
        with self._conn:
            self._conn.execute(
                """
                UPDATE key_history SET status = 'cancelled'
                WHERE status = 'pending'
                  AND id NOT IN (
                      SELECT MAX(id) FROM key_history
                      WHERE status = 'pending' GROUP BY user_id
                  )
                """
            )
        # Created AFTER the heal sweeps above so a legacy DB that held extra pending
        # rows is reduced to one-per-user before the unique index would reject it.
        # Idempotent (IF NOT EXISTS); a partial index so it only constrains 'pending'
        # rows (active/superseded/cancelled are unbounded).
        with self._conn:
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS "
                "ux_key_history_one_pending_per_user "
                "ON key_history(user_id) WHERE status = 'pending'"
            )

    # -- identity --------------------------------------------------------------
    def upsert_identity(
        self,
        user_id: str,
        x25519_pub: str,
        ed25519_pub: str,
        key_id: str,
        wrapped_privkeys: bytes,
        kdf_salt: str,
        kdf_ops: int,
        kdf_mem: int,
        kdf_alg: int,
        kdf_nonce: str,
    ) -> None:
        """Insert or update a user's public bundle + passphrase-wrapped private keys.

        The wrapped private keys are an opaque BLOB the server can never open.
        `kdf_nonce` is the libsodium secretbox nonce that wraps them — NOT secret,
        stored OPAQUELY as the client's base64url string (never decoded) and needed
        by a 2nd device to unwrap (roaming login).
        """
        now = int(time.time())
        with self._lock, self._conn:
            # Ensure a users row exists (identity.user_id is an FK to users).
            self._conn.execute(
                "INSERT INTO users (user_id, created_at) VALUES (?, ?) "
                "ON CONFLICT(user_id) DO NOTHING",
                (user_id, now),
            )
            self._conn.execute(
                """
                INSERT INTO identity (
                    user_id, x25519_pub, ed25519_pub, key_id, wrapped_privkeys,
                    kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    x25519_pub       = excluded.x25519_pub,
                    ed25519_pub      = excluded.ed25519_pub,
                    key_id           = excluded.key_id,
                    wrapped_privkeys = excluded.wrapped_privkeys,
                    kdf_salt         = excluded.kdf_salt,
                    kdf_ops          = excluded.kdf_ops,
                    kdf_mem          = excluded.kdf_mem,
                    kdf_alg          = excluded.kdf_alg,
                    kdf_nonce        = excluded.kdf_nonce,
                    updated_at       = excluded.updated_at
                """,
                (
                    user_id,
                    x25519_pub,
                    ed25519_pub,
                    key_id,
                    wrapped_privkeys,
                    kdf_salt,
                    kdf_ops,
                    kdf_mem,
                    kdf_alg,
                    kdf_nonce,
                    now,
                ),
            )

    def insert_identity_once(
        self,
        user_id: str,
        x25519_pub: str,
        ed25519_pub: str,
        key_id: str,
        wrapped_privkeys: bytes,
        kdf_salt: str,
        kdf_ops: int,
        kdf_mem: int,
        kdf_alg: int,
        kdf_nonce: str,
    ) -> None:
        """Write-once insert of a user's pinned identity (Finding F2).

        A PLAIN INSERT (no ON CONFLICT): if the user already has a pinned identity
        the UNIQUE PRIMARY KEY makes sqlite raise `IntegrityError`, so a race or a
        second `identity/init` can NEVER overwrite the irreversible first pin. The
        rotation-confirm promotion path keeps using `upsert_identity` (it
        legitimately UPDATES the pinned key). The wrapped private keys stay an
        opaque BLOB the server can never open; `kdf_nonce` is the (public) secretbox
        nonce stored verbatim. The caller maps the IntegrityError to HTTP 409.
        """
        now = int(time.time())
        with self._lock, self._conn:
            # Ensure a users row exists (identity.user_id is an FK to users). This
            # is itself idempotent and does NOT make the identity insert non-strict.
            self._conn.execute(
                "INSERT INTO users (user_id, created_at) VALUES (?, ?) "
                "ON CONFLICT(user_id) DO NOTHING",
                (user_id, now),
            )
            # PLAIN insert — no ON CONFLICT clause. A second pin raises IntegrityError.
            self._conn.execute(
                """
                INSERT INTO identity (
                    user_id, x25519_pub, ed25519_pub, key_id, wrapped_privkeys,
                    kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    x25519_pub,
                    ed25519_pub,
                    key_id,
                    wrapped_privkeys,
                    kdf_salt,
                    kdf_ops,
                    kdf_mem,
                    kdf_alg,
                    kdf_nonce,
                    now,
                ),
            )

    def init_identity_atomic(
        self,
        user_id: str,
        x25519_pub: str,
        ed25519_pub: str,
        key_id: str,
        wrapped_privkeys: bytes,
        kdf_salt: str,
        kdf_ops: int,
        kdf_mem: int,
        kdf_alg: int,
        kdf_nonce: str,
    ) -> None:
        """Atomically pin a user's first identity and its initial 'active' key_history row."""
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO users (user_id, created_at) VALUES (?, ?) "
                "ON CONFLICT(user_id) DO NOTHING",
                (user_id, now),
            )
            self._conn.execute(
                """
                INSERT INTO identity (
                    user_id, x25519_pub, ed25519_pub, key_id, wrapped_privkeys,
                    kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    x25519_pub,
                    ed25519_pub,
                    key_id,
                    wrapped_privkeys,
                    kdf_salt,
                    kdf_ops,
                    kdf_mem,
                    kdf_alg,
                    kdf_nonce,
                    now,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO key_history (user_id, key_id, ed25519_pub, status, created_at)
                VALUES (?, ?, ?, 'active', ?)
                """,
                (user_id, key_id, ed25519_pub, now),
            )

    # -- conversations ---------------------------------------------------------
    def create_conversation(self, conv_id: str, member_a: str, member_b: str) -> None:
        """Create a 2-member conversation. Stores both members so membership can
        later be enforced (B8). Idempotent on conv_id."""
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO conversations (conv_id, member_a, member_b) VALUES (?, ?, ?) "
                "ON CONFLICT(conv_id) DO NOTHING",
                (conv_id, member_a, member_b),
            )

    def _members(self, conv_id: str) -> tuple[str, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT member_a, member_b FROM conversations WHERE conv_id = ?",
                (conv_id,),
            ).fetchone()
        if row is None:
            return None
        return row["member_a"], row["member_b"]

    # -- messages --------------------------------------------------------------
    def insert_message(
        self,
        conv_id: str,
        msg_id: str,
        sender_id: str,
        sender_key_id: str,
        seq: int,
        created_at: int,
        sealed: dict[str, str],
        signature: str,
        has_attachment: bool,
    ) -> None:
        """Append one ciphertext message. `sealed` is stored as JSON. Append-only.

        `sender_key_id` is the (public) keyId of the sender's signing key from the
        signed Envelope; a recipient needs it to pick the correct pinned bundle to
        verify the detached Ed25519 `signature` (it is NOT a secret).
        """
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO messages (
                    msg_id, conv_id, sender_id, sender_key_id, seq, created_at,
                    sealed, signature, has_attachment
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg_id,
                    conv_id,
                    sender_id,
                    sender_key_id,
                    seq,
                    created_at,
                    json.dumps(sealed),
                    signature,
                    1 if has_attachment else 0,
                ),
            )

    def insert_message_unless_send_blocked(
        self,
        *,
        conv_id: str,
        msg_id: str,
        sender_id: str,
        sender_key_id: str,
        seq: int,
        created_at: int,
        sealed: dict[str, str],
        signature: str,
        has_attachment: bool,
        member_a: str,
        member_b: str,
    ) -> None:
        """Atomically: re-check the sender has NO pending rotation, ensure the
        conversation row, and append the ciphertext message — all in ONE serialized
        transaction (Finding F4).

        The plain `post_message` path checks `is_send_blocked` and THEN inserts in
        two separate statements, so a rotation that creates a pending row in between
        could let a send slip through after the account is supposed to be blocked.
        Doing the pending-check + insert under a single `BEGIN IMMEDIATE` write
        transaction closes that race: the rotation's `append_key_history` (also a
        write) either commits before this txn takes the write lock (and is then seen
        by the pending re-check -> `SendBlocked`) or after (and this message is
        already in). Raises `SendBlocked` if a pending rotation exists at insert
        time; lets sqlite raise on a duplicate msg_id/seq (mapped to 409 upstream).
        All SQL is parameterized.
        """
        conn = self._atomic_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                pending = conn.execute(
                    "SELECT 1 FROM key_history "
                    "WHERE user_id = ? AND status = 'pending' LIMIT 1",
                    (sender_id,),
                ).fetchone()
                if pending is not None:
                    conn.execute("ROLLBACK")
                    raise SendBlocked("sender has a pending key rotation")
                # Ensure the conversation row exists (FK target) — idempotent.
                conn.execute(
                    "INSERT INTO conversations (conv_id, member_a, member_b) VALUES (?, ?, ?) "
                    "ON CONFLICT(conv_id) DO NOTHING",
                    (conv_id, member_a, member_b),
                )
                conn.execute(
                    """
                    INSERT INTO messages (
                        msg_id, conv_id, sender_id, sender_key_id, seq, created_at,
                        sealed, signature, has_attachment
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg_id,
                        conv_id,
                        sender_id,
                        sender_key_id,
                        seq,
                        created_at,
                        json.dumps(sealed),
                        signature,
                        1 if has_attachment else 0,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    def messages_for(
        self, conv_id: str, requester: str, since_seq: int
    ) -> list[dict]:
        """Return this conversation's messages with seq > since_seq, ordered by seq.

        Raises NotAMember (a PermissionError) if `requester` is neither member of
        the conversation — the data layer is what lets the API enforce membership
        (B8). `sealed` is parsed back into a dict on the way out.
        """
        with self._lock:
            members = self._members(conv_id)
            if members is None or requester not in members:
                raise NotAMember(
                    f"requester {requester!r} is not a member of conversation {conv_id!r}"
                )

            cur = self._conn.execute(
                """
                SELECT msg_id, conv_id, sender_id, sender_key_id, seq, created_at,
                       sealed, signature, has_attachment
                FROM messages
                WHERE conv_id = ? AND seq > ?
                ORDER BY seq ASC
                """,
                (conv_id, since_seq),
            )
            fetched = cur.fetchall()
        rows: list[dict] = []
        for row in fetched:
            d = dict(row)
            d["sealed"] = json.loads(d["sealed"])
            d["has_attachment"] = bool(d["has_attachment"])
            rows.append(d)
        return rows

    # -- blobs (Task 2.6, spec §6 / H7 / L2) -----------------------------------
    def reserve_and_insert_blob(
        self,
        *,
        blob_id: str,
        conv_id: str,
        owner_id: str,
        size: int,
        path: str,
        member_a: str,
        member_b: str,
        per_user_quota_bytes: int,
        global_cap_bytes: int,
    ) -> bool:
        """Atomically check quota + global cap, ensure the conversation row, and
        insert the blob's metadata — all in ONE serialized transaction.

        Returns True if the blob was recorded, False if it would exceed the
        per-user quota OR the global cap (in which case NOTHING is written — the
        caller deletes the just-written file). Doing the read+check+insert under a
        single `BEGIN IMMEDIATE` write transaction closes the TOCTOU window where
        two concurrent uploads each read stale totals, both pass, and both insert
        (B10 — a referenced blob is never evicted; the cap is never silently
        overshot). All SQL is parameterized.
        """
        # Run on a DEDICATED connection (Finding 2 review) so this explicit
        # transaction never shares state with the shared `self._conn` (which may
        # have an unrelated implicit transaction open under concurrency). SQLite's
        # file lock — taken up front by BEGIN IMMEDIATE — serializes this against
        # every other writer, so the SUM reads see a consistent snapshot no other
        # upload/insert can race past (closes the TOCTOU window). All parameterized.
        conn = self._atomic_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                user_total = int(
                    conn.execute(
                        "SELECT COALESCE(SUM(size), 0) AS t FROM blobs WHERE owner_id = ?",
                        (owner_id,),
                    ).fetchone()["t"]
                )
                grand_total = int(
                    conn.execute(
                        "SELECT COALESCE(SUM(size), 0) AS t FROM blobs"
                    ).fetchone()["t"]
                )
                if (
                    user_total + size > per_user_quota_bytes
                    or grand_total + size > global_cap_bytes
                ):
                    conn.execute("ROLLBACK")
                    return False
                # Ensure the conversation row exists (FK target) — idempotent.
                conn.execute(
                    "INSERT INTO conversations (conv_id, member_a, member_b) VALUES (?, ?, ?) "
                    "ON CONFLICT(conv_id) DO NOTHING",
                    (conv_id, member_a, member_b),
                )
                conn.execute(
                    """
                    INSERT INTO blobs (blob_id, conv_id, owner_id, size, created_at, path)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (blob_id, conv_id, owner_id, size, int(time.time()), path),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return True

    def get_blob(self, blob_id: str) -> dict | None:
        """Return a blob's metadata row (incl. `conv_id` for the membership check
        and `path` for serving), or None if there is no such blob."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT blob_id, conv_id, owner_id, size, created_at, path
                FROM blobs WHERE blob_id = ?
                """,
                (blob_id,),
            ).fetchone()
        return None if row is None else dict(row)

    def collect_unreferenced_blobs(self, cutoff: int) -> list[str]:
        """ATOMICALLY select-and-delete unreferenced draft blob ROWS older than
        `cutoff`; return the on-disk paths of the rows removed.

        BLIND-RELAY retention model (spec L2 / B10): the blob<->message link lives
        ENCRYPTED inside the message ciphertext, so the server can never match a
        blob id to a message. We therefore define "referenced" structurally: a
        blob is referenced once ANY message exists in its conversation created
        AT/AFTER the blob was uploaded — i.e. the §5.4 flow (upload blob, THEN post
        the message that embeds it) moved on. A blob older than the TTL with NO such
        following message is a true DRAFT/orphan and is collected. This never
        deletes a referenced blob and ties a blob's fate to its conversation's
        messages (expire together).

        Race-safety (Finding 3 review): the select + delete run inside ONE
        `BEGIN IMMEDIATE` transaction so a message insert (also a write) cannot
        interleave between "decide it is unreferenced" and "delete it" — a message
        appended for the conversation either commits before this txn takes the
        write lock (and is then seen by the NOT EXISTS, protecting the blob) or
        after (and the row is already gone). The caller unlinks the returned files
        AFTER the rows are committed-deleted; a file briefly outliving its row is
        harmless (no row -> not fetchable, not re-selected). All SQL parameterized.
        """
        # Dedicated connection (Finding 2 review) — see `_atomic_conn`. The whole
        # select+delete runs under one BEGIN IMMEDIATE so a concurrent message
        # insert cannot interleave between deciding a blob is unreferenced and
        # deleting it (Finding 3).
        paths: list[str] = []
        conn = self._atomic_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute(
                    """
                    SELECT b.blob_id AS blob_id, b.path AS path
                    FROM blobs b
                    WHERE b.created_at < ?
                      AND NOT EXISTS (
                          SELECT 1 FROM messages m
                          WHERE m.conv_id = b.conv_id
                            AND m.created_at >= b.created_at
                      )
                    """,
                    (cutoff,),
                ).fetchall()
                for r in rows:
                    conn.execute(
                        "DELETE FROM blobs WHERE blob_id = ?", (r["blob_id"],)
                    )
                    paths.append(r["path"])
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return paths

    # -- identity introspection ------------------------------------------------
    def get_identity(self, user_id: str) -> dict | None:
        """Return a user's currently-pinned public bundle + wrapped keys, or None.

        Used by the API layer to serve `/identity/me/wrapped` and to build the
        pinned bundles in `/contacts`. `wrapped_privkeys` stays an opaque BLOB.
        """
        with self._lock:
            row = self._conn.execute(
                """
                SELECT user_id, x25519_pub, ed25519_pub, key_id, wrapped_privkeys,
                       kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce, updated_at
                FROM identity WHERE user_id = ?
                """,
                (user_id,),
            ).fetchone()
        return None if row is None else dict(row)

    def identity_exists(self, user_id: str) -> bool:
        """True iff `user_id` has already run `identity/init` (init-once — H4)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM identity WHERE user_id = ?", (user_id,)
            ).fetchone()
        return row is not None

    # -- key history + rotation (amendment B9 / spec C3, H4) -------------------
    def append_key_history(
        self,
        user_id: str,
        key_id: str,
        ed25519_pub: str,
        *,
        status: str,
        x25519_pub: str | None = None,
        wrapped_privkeys: bytes | None = None,
        kdf_salt: str | None = None,
        kdf_ops: int | None = None,
        kdf_mem: int | None = None,
        kdf_alg: int | None = None,
        kdf_nonce: str | None = None,
    ) -> None:
        """Append one immutable key-history row (initial pin or a rotation).

        Append-only: existing rows are never rewritten here. `status` is the
        lifecycle state of THIS key at insert time ('active' for the first pin,
        'pending' for an accepted-but-unconfirmed rotation).

        A 'pending' rotation MUST carry the FULL new bundle (the new x25519 box
        key, the opaque wrapped private blob, the KDF params, AND the secretbox
        nonce that wraps the blob) so `confirm_key` can promote the WHOLE identity
        atomically — not just the Ed25519 sign key. Without the box key + wrapped
        blob + nonce a confirmed rotation would leave peers sealing to a stale box
        key and roaming login pulling a blob it cannot unwrap. The initial 'active'
        pin omits them (the bundle already lives in `identity`); the wrapped blob
        stays an opaque BLOB and the nonce an opaque string (blind relay)."""
        if status not in ("active", "pending", "superseded", "cancelled"):
            raise ValueError("invalid key_history status")
        if status == "pending" and (
            x25519_pub is None
            or wrapped_privkeys is None
            or kdf_salt is None
            or kdf_ops is None
            or kdf_mem is None
            or kdf_alg is None
            or kdf_nonce is None
        ):
            # A pending rotation that drops the box key / wrapped blob / nonce is
            # exactly the Finding-1 bug; refuse it instead of persisting a partial
            # bundle (a missing nonce would break post-rotation roaming unlock).
            raise ValueError("pending rotation requires the full new bundle")
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO key_history (
                    user_id, key_id, ed25519_pub, status, created_at,
                    x25519_pub, wrapped_privkeys, kdf_salt, kdf_ops, kdf_mem,
                    kdf_alg, kdf_nonce
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    key_id,
                    ed25519_pub,
                    status,
                    now,
                    x25519_pub,
                    wrapped_privkeys,
                    kdf_salt,
                    kdf_ops,
                    kdf_mem,
                    kdf_alg,
                    kdf_nonce,
                ),
            )

    def key_history(self, user_id: str) -> list[dict]:
        """Return this user's full key history in append order (oldest first).

        Includes the pending bundle columns (x25519_pub, wrapped_privkeys, KDF
        params) so callers/tests can see the full row; they are NULL for the
        initial 'active' pin."""
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT id, user_id, key_id, ed25519_pub, status, created_at,
                       x25519_pub, wrapped_privkeys, kdf_salt, kdf_ops, kdf_mem,
                       kdf_alg, kdf_nonce
                FROM key_history WHERE user_id = ? ORDER BY id ASC
                """,
                (user_id,),
            )
            fetched = cur.fetchall()
        return [dict(r) for r in fetched]

    def current_key_id(self, user_id: str) -> str | None:
        """The key_id of the user's currently-pinned identity, or None.

        Reads the `identity` table (the single source of truth for the pinned
        key); a pending rotation has NOT yet replaced it.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT key_id FROM identity WHERE user_id = ?", (user_id,)
            ).fetchone()
        return None if row is None else row["key_id"]

    def is_send_blocked(self, user_id: str) -> bool:
        """True iff the user has an unconfirmed (pending) key rotation.

        While a rotation is pending re-verify, the account's sends are BLOCKED
        until the new key is confirmed out of band (spec C3/H4)."""
        return self.has_pending_rotation(user_id)

    def has_pending_rotation(self, user_id: str) -> bool:
        """True iff the user currently has any 'pending' key_history row.

        Used by the API to reject a second rotation while one is already pending
        (Finding 2): two simultaneous pending rows could permanently send-block
        the account, since confirm promotes only the one key it is given."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM key_history WHERE user_id = ? AND status = 'pending' LIMIT 1",
                (user_id,),
            ).fetchone()
        return row is not None

    def confirm_key(self, user_id: str, key_id: str) -> None:
        """Confirm a pending rotation out of band: promote it to the pinned key.

        Atomically (single transaction):
          * supersedes the prior active key,
          * promotes the named pending row to 'active',
          * CANCELS every OTHER still-pending row for this user (Finding 2 — so a
            second pending rotation can never leave the account permanently
            send-blocked), and
          * repoints the `identity` table to the confirmed key's FULL bundle —
            key_id, Ed25519 sign pub, x25519 box pub, the opaque wrapped private
            blob, the KDF params, and the secretbox nonce (Finding 1 — not just
            the sign key; the nonce is needed for post-rotation roaming unlock).

        Raises KeyError if there is no pending row for (user_id, key_id) — the API
        maps that to a generic client error.
        """
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id, ed25519_pub, x25519_pub, wrapped_privkeys,
                       kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce
                FROM key_history
                WHERE user_id = ? AND key_id = ? AND status = 'pending'
                """,
                (user_id, key_id),
            ).fetchone()
            if row is None:
                raise KeyError("no pending key to confirm for this user")
            now = int(time.time())
            with self._conn:
                # Supersede the prior active key.
                self._conn.execute(
                    "UPDATE key_history SET status = 'superseded' "
                    "WHERE user_id = ? AND status = 'active'",
                    (user_id,),
                )
                # Cancel any OTHER pending rotations so the account is never left
                # permanently send-blocked (Finding 2).
                self._conn.execute(
                    "UPDATE key_history SET status = 'cancelled' "
                    "WHERE user_id = ? AND status = 'pending' AND id != ?",
                    (user_id, row["id"]),
                )
                # Promote the confirmed pending row.
                self._conn.execute(
                    "UPDATE key_history SET status = 'active' WHERE id = ?",
                    (row["id"],),
                )
                # Repoint the pinned identity to the confirmed key's FULL bundle. A
                # rotation always carries the full bundle (enforced in
                # append_key_history), so none of these should be NULL.
                self._conn.execute(
                    """
                    UPDATE identity SET
                        key_id           = ?,
                        ed25519_pub      = ?,
                        x25519_pub       = ?,
                        wrapped_privkeys = ?,
                        kdf_salt         = ?,
                        kdf_ops          = ?,
                        kdf_mem          = ?,
                        kdf_alg          = ?,
                        kdf_nonce        = ?,
                        updated_at       = ?
                    WHERE user_id = ?
                    """,
                    (
                        key_id,
                        row["ed25519_pub"],
                        row["x25519_pub"],
                        row["wrapped_privkeys"],
                        row["kdf_salt"],
                        row["kdf_ops"],
                        row["kdf_mem"],
                        row["kdf_alg"],
                        row["kdf_nonce"],
                        now,
                        user_id,
                    ),
                )
