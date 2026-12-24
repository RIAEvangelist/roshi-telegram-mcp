"""Non-destructive SHA-256 SQLite FTS5 local vault for Roshi's Telegram MCP.

Stores accounts, chats (channels, groups, supergroups, forum supergroups, DMs, bots, saved),
forum topics, messages, media metadata/files, drafts, watch rules, and immutable audit logs
under `<TWiN/Roshi-MCP>/telegram/vault/telegram_vault.db`.

Chain-of-Custody Invariants:
  - Never deletes historical vaulted messages if edited or deleted remotely;
    preserves `original_text`, `edit_history_json`, `deleted_remotely_at`, and `sha256`.
  - All read/search/export methods enforce `TelegramPolicy` ignore lists and redaction rules.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from . import SUPPORTED_CHAT_TYPES
from .config import ensure_private_dir, get_default_exports_dir, get_default_vault_dir, mask_secret
from .policy import TelegramPolicy, load_policy


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class TelegramVault:
    """SQLite FTS5 vault spanning Telegram Web, Bot API, MTProto user sessions, and Desktop exports."""

    def __init__(self, db_path: Path | None = None, *, config_dir: Path | None = None) -> None:
        vault_dir = ensure_private_dir(db_path.parent if db_path else get_default_vault_dir())
        self.db_path = (db_path or (vault_dir / "telegram_vault.db")).resolve()
        self.config_dir = config_dir
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    connection_mode TEXT DEFAULT 'twin_bridge',
                    account_type TEXT DEFAULT 'user',
                    handle TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    external_id TEXT DEFAULT '',
                    profile_directory TEXT DEFAULT '',
                    browser_id TEXT DEFAULT 'chrome',
                    token_configured INTEGER DEFAULT 0,
                    token_preview TEXT DEFAULT '',
                    status TEXT DEFAULT 'configured',
                    last_synced_at TEXT DEFAULT '',
                    last_update_offset INTEGER DEFAULT 0,
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chats (
                    chat_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    external_chat_id TEXT DEFAULT '',
                    chat_type TEXT NOT NULL DEFAULT 'private',
                    title TEXT DEFAULT '',
                    username TEXT DEFAULT '',
                    is_forum INTEGER DEFAULT 0,
                    member_count INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    last_message_at TEXT DEFAULT '',
                    last_snippet TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS topics (
                    topic_id TEXT PRIMARY KEY,
                    chat_id TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    external_thread_id TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    icon_color INTEGER DEFAULT 0,
                    is_closed INTEGER DEFAULT 0,
                    message_count INTEGER DEFAULT 0,
                    last_message_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    chat_id TEXT NOT NULL,
                    topic_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    external_message_id TEXT DEFAULT '',
                    reply_to_message_id TEXT DEFAULT '',
                    sender_name TEXT DEFAULT '',
                    sender_id TEXT DEFAULT '',
                    sender_username TEXT DEFAULT '',
                    direction TEXT DEFAULT 'inbound',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    forward_from TEXT DEFAULT '',
                    views_count INTEGER DEFAULT 0,
                    attachments_json TEXT DEFAULT '[]',
                    reactions_json TEXT DEFAULT '[]',
                    sent_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS media_items (
                    media_id TEXT PRIMARY KEY,
                    message_id TEXT DEFAULT '',
                    chat_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    media_type TEXT DEFAULT 'document',
                    file_id TEXT DEFAULT '',
                    file_unique_id TEXT DEFAULT '',
                    file_name TEXT DEFAULT '',
                    mime_type TEXT DEFAULT '',
                    file_size INTEGER DEFAULT 0,
                    width INTEGER DEFAULT 0,
                    height INTEGER DEFAULT 0,
                    duration_seconds INTEGER DEFAULT 0,
                    local_path TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    kind TEXT NOT NULL DEFAULT 'message',
                    chat_id TEXT DEFAULT '',
                    topic_id TEXT DEFAULT '',
                    target_label TEXT DEFAULT '',
                    reply_to_message_id TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    media_paths_json TEXT DEFAULT '[]',
                    parse_mode TEXT DEFAULT '',
                    status TEXT DEFAULT 'draft',
                    last_preview_at TEXT DEFAULT '',
                    published_external_id TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    chat_type TEXT DEFAULT 'all',
                    chat_filter TEXT DEFAULT '',
                    keyword TEXT DEFAULT '',
                    sender_filter TEXT DEFAULT '',
                    action TEXT DEFAULT 'notify_agent_board',
                    enabled INTEGER DEFAULT 1,
                    hits_count INTEGER DEFAULT 0,
                    last_hit_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    chat_type TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    dry_run INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'ok',
                    summary TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    item_type,
                    item_id UNINDEXED,
                    chat_type,
                    chat_id UNINDEXED,
                    account_id UNINDEXED,
                    author,
                    title,
                    body,
                    timestamp UNINDEXED
                );

                CREATE INDEX IF NOT EXISTS idx_chats_type ON chats(chat_type, last_message_at DESC);
                CREATE INDEX IF NOT EXISTS idx_topics_chat ON topics(chat_id, last_message_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_topic ON messages(topic_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_media_chat ON media_items(chat_id, created_at DESC);
                """
            )

    def _policy(self, policy: TelegramPolicy | None = None) -> TelegramPolicy:
        return policy if policy is not None else load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        item_type: str,
        item_id: str,
        chat_type: str,
        chat_id: str,
        account_id: str,
        author: str,
        title: str,
        body: str,
        timestamp: str,
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE item_type = ? AND item_id = ?",
            (item_type, item_id),
        )
        conn.execute(
            """
            INSERT INTO vault_fts (item_type, item_id, chat_type, chat_id, account_id, author, title, body, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_type, item_id, chat_type, chat_id, account_id, author, title, body, timestamp),
        )

    # ── Accounts ─────────────────────────────────────────────────────────────

    def upsert_account(
        self,
        *,
        account_id: str | None = None,
        connection_mode: str = "twin_bridge",
        account_type: str = "user",
        handle: str = "",
        display_name: str = "",
        external_id: str = "",
        profile_directory: str = "",
        browser_id: str = "chrome",
        token_configured: bool | None = None,
        token_preview: str | None = None,
        status: str = "connected",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        mode = (connection_mode or "twin_bridge").strip().lower()
        now = _utc_now()
        slug = (handle or external_id or display_name or "default").strip().lower().lstrip("@").replace(" ", "_")
        aid = (account_id or f"{mode}:{slug}").strip()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            if existing:
                meta_merged = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta_merged.update(metadata)
                tok_cfg = existing["token_configured"] if token_configured is None else (1 if token_configured else 0)
                tok_prev = existing["token_preview"] if token_preview is None else mask_secret(token_preview)
                conn.execute(
                    """
                    UPDATE accounts
                    SET connection_mode=?, account_type=?, handle=?, display_name=?, external_id=?,
                        profile_directory=?, browser_id=?, token_configured=?, token_preview=?,
                        status=?, metadata_json=?, updated_at=?
                    WHERE account_id=?
                    """,
                    (
                        mode or existing["connection_mode"],
                        account_type or existing["account_type"],
                        handle or existing["handle"],
                        display_name or existing["display_name"],
                        external_id or existing["external_id"],
                        profile_directory or existing["profile_directory"],
                        browser_id or existing["browser_id"],
                        tok_cfg,
                        tok_prev,
                        status or existing["status"],
                        json.dumps(meta_merged),
                        now,
                        aid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, connection_mode, account_type, handle, display_name, external_id,
                        profile_directory, browser_id, token_configured, token_preview, status,
                        metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        mode,
                        account_type,
                        handle,
                        display_name or handle or aid,
                        external_id,
                        profile_directory,
                        browser_id,
                        1 if token_configured else 0,
                        mask_secret(token_preview) if token_preview else "",
                        status,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
        return self._account_row(row)

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._account_row(row) if row else None

    def mark_account_synced(self, account_id: str, *, update_offset: int | None = None) -> None:
        now = _utc_now()
        with self._connect() as conn:
            if update_offset is not None:
                conn.execute(
                    "UPDATE accounts SET last_synced_at = ?, last_update_offset = ?, updated_at = ? WHERE account_id = ?",
                    (now, int(update_offset), now, account_id),
                )
            else:
                conn.execute(
                    "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                    (now, now, account_id),
                )

    def list_accounts(self, *, connection_mode: str | None = None, policy: TelegramPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM accounts"
        params: list[Any] = []
        if connection_mode:
            sql += " WHERE connection_mode = ?"
            params.append(connection_mode.strip().lower())
        sql += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"]):
                continue
            out.append(self._account_row(r))
        return out

    def remove_account(self, account_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM accounts WHERE account_id = ?", (account_id,))
            return cur.rowcount > 0

    def _account_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": r["account_id"],
            "connection_mode": r["connection_mode"],
            "account_type": r["account_type"],
            "handle": r["handle"],
            "display_name": r["display_name"],
            "external_id": r["external_id"],
            "profile_directory": r["profile_directory"],
            "browser_id": r["browser_id"],
            "token_configured": bool(r["token_configured"]),
            "token_preview": r["token_preview"],
            "status": r["status"],
            "last_synced_at": r["last_synced_at"],
            "last_update_offset": int(r["last_update_offset"] or 0),
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Chats & Forum Topics ──────────────────────────────────────────────────

    def upsert_chat(
        self,
        *,
        chat_type: str = "private",
        chat_id: str | None = None,
        account_id: str = "",
        external_chat_id: str = "",
        title: str = "",
        username: str = "",
        is_forum: bool = False,
        member_count: int = 0,
        unread_count: int = 0,
        last_message_at: str = "",
        last_snippet: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ctype = (chat_type or "private").strip().lower()
        if ctype not in SUPPORTED_CHAT_TYPES:
            ctype = "supergroup" if is_forum else "group"
        if is_forum and ctype in ("group", "supergroup"):
            ctype = "forum"
        cid = (
            chat_id
            or (
                f"tg_{ctype}_{external_chat_id}"
                if external_chat_id
                else f"tg_{ctype}_{_sha256_text(f'{account_id}|{title}|{username}')[:14]}"
            )
        ).strip()
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM chats WHERE chat_id = ?", (cid,)).fetchone()
            if existing:
                meta = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta.update(metadata)
                conn.execute(
                    """
                    UPDATE chats
                    SET chat_type=?, account_id=?, external_chat_id=?, title=?, username=?,
                        is_forum=?, member_count=?, unread_count=?, last_message_at=?,
                        last_snippet=?, metadata_json=?, updated_at=?
                    WHERE chat_id=?
                    """,
                    (
                        ctype or existing["chat_type"],
                        account_id or existing["account_id"],
                        external_chat_id or existing["external_chat_id"],
                        title or existing["title"],
                        username or existing["username"],
                        1 if (is_forum or existing["is_forum"]) else 0,
                        int(member_count or existing["member_count"] or 0),
                        int(unread_count if unread_count is not None else existing["unread_count"]),
                        last_message_at or existing["last_message_at"],
                        last_snippet or existing["last_snippet"],
                        json.dumps(meta),
                        now,
                        cid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO chats (
                        chat_id, account_id, external_chat_id, chat_type, title, username,
                        is_forum, member_count, unread_count, last_message_at, last_snippet,
                        metadata_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        account_id,
                        external_chat_id,
                        ctype,
                        title,
                        username,
                        1 if is_forum else 0,
                        int(member_count or 0),
                        int(unread_count or 0),
                        last_message_at or now,
                        last_snippet,
                        json.dumps(metadata or {}),
                        now,
                    ),
                )
            self._upsert_fts(
                conn,
                item_type="chat",
                item_id=cid,
                chat_type=ctype,
                chat_id=cid,
                account_id=account_id,
                author=username,
                title=title,
                body=last_snippet,
                timestamp=last_message_at or now,
            )
            row = conn.execute("SELECT * FROM chats WHERE chat_id = ?", (cid,)).fetchone()
        return self._chat_row(row)

    def list_chats(
        self,
        *,
        chat_type: str | None = None,
        account_id: str | None = None,
        query: str | None = None,
        limit: int = 50,
        policy: TelegramPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM chats WHERE 1=1"
        params: list[Any] = []
        if chat_type:
            ct = chat_type.strip().lower()
            pol.assert_chat_type_allowed(ct)
            sql += " AND chat_type = ?"
            params.append(ct)
        if account_id:
            sql += " AND account_id = ?"
            params.append(account_id.strip())
        if query:
            like = f"%{query.strip()}%"
            sql += " AND (title LIKE ? OR username LIKE ? OR last_snippet LIKE ?)"
            params.extend([like, like, like])
        sql += " ORDER BY last_message_at DESC, updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_chat_type_allowed(r["chat_type"]):
                continue
            if pol.is_ignored(
                account_id=r["account_id"],
                chat_id=r["chat_id"],
                chat_title=r["title"],
                text=r["last_snippet"],
            ):
                continue
            d = self._chat_row(r)
            d["last_snippet"] = pol.redact_text(d["last_snippet"])
            out.append(d)
        return out

    def _chat_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "chat_id": r["chat_id"],
            "account_id": r["account_id"],
            "external_chat_id": r["external_chat_id"],
            "chat_type": r["chat_type"],
            "title": r["title"],
            "username": r["username"],
            "is_forum": bool(r["is_forum"]),
            "member_count": int(r["member_count"] or 0),
            "unread_count": int(r["unread_count"] or 0),
            "last_message_at": r["last_message_at"],
            "last_snippet": r["last_snippet"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    def upsert_topic(
        self,
        *,
        chat_id: str,
        external_thread_id: str | int,
        title: str,
        topic_id: str | None = None,
        account_id: str = "",
        icon_color: int = 0,
        is_closed: bool = False,
        last_message_at: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ext_tid = str(external_thread_id).strip()
        tid = (topic_id or f"{chat_id}:topic:{ext_tid}").strip()
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM topics WHERE topic_id = ?", (tid,)).fetchone()
            if existing:
                meta = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta.update(metadata)
                conn.execute(
                    """
                    UPDATE topics
                    SET title=?, icon_color=?, is_closed=?, last_message_at=?, metadata_json=?, updated_at=?
                    WHERE topic_id=?
                    """,
                    (
                        title or existing["title"],
                        int(icon_color or existing["icon_color"] or 0),
                        1 if is_closed else 0,
                        last_message_at or existing["last_message_at"],
                        json.dumps(meta),
                        now,
                        tid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO topics (
                        topic_id, chat_id, account_id, external_thread_id, title,
                        icon_color, is_closed, message_count, last_message_at, metadata_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tid,
                        chat_id,
                        account_id,
                        ext_tid,
                        title,
                        int(icon_color or 0),
                        1 if is_closed else 0,
                        0,
                        last_message_at or now,
                        json.dumps(metadata or {}),
                        now,
                    ),
                )
            self._upsert_fts(
                conn,
                item_type="topic",
                item_id=tid,
                chat_type="forum",
                chat_id=chat_id,
                account_id=account_id,
                author="",
                title=title,
                body=title,
                timestamp=last_message_at or now,
            )
            row = conn.execute("SELECT * FROM topics WHERE topic_id = ?", (tid,)).fetchone()
        return self._topic_row(row)

    def list_topics(
        self,
        *,
        chat_id: str | None = None,
        limit: int = 100,
        policy: TelegramPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM topics WHERE 1=1"
        params: list[Any] = []
        if chat_id:
            sql += " AND chat_id = ?"
            params.append(chat_id.strip())
        sql += " ORDER BY last_message_at DESC, updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], chat_id=r["chat_id"], topic_id=r["topic_id"]):
                continue
            out.append(self._topic_row(r))
        return out

    def _topic_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "topic_id": r["topic_id"],
            "chat_id": r["chat_id"],
            "account_id": r["account_id"],
            "external_thread_id": r["external_thread_id"],
            "title": r["title"],
            "icon_color": int(r["icon_color"] or 0),
            "is_closed": bool(r["is_closed"]),
            "message_count": int(r["message_count"] or 0),
            "last_message_at": r["last_message_at"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    # ── Messages & Media (Non-Destructive SHA-256 Chain of Custody) ───────────

    def upsert_message(
        self,
        *,
        chat_id: str,
        topic_id: str = "",
        message_id: str | None = None,
        account_id: str = "",
        external_message_id: str = "",
        reply_to_message_id: str = "",
        sender_name: str = "",
        sender_id: str = "",
        sender_username: str = "",
        direction: str = "inbound",
        body: str = "",
        forward_from: str = "",
        views_count: int = 0,
        attachments: list[dict[str, Any]] | None = None,
        reactions: list[dict[str, Any]] | None = None,
        sent_at: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
        chat_type: str = "private",
    ) -> dict[str, Any]:
        now = _utc_now()
        ts = sent_at or now
        att_seed = json.dumps(attachments or [], sort_keys=True) if attachments else ""
        mid = (
            message_id
            or (
                f"tgmsg_{chat_id}_{external_message_id}"
                if external_message_id
                else f"tgmsg_{_sha256_text(f'{chat_id}|{topic_id}|{sender_name}|{ts}|{body}|{att_seed}')[:18]}"
            )
        ).strip()
        digest = _sha256_text(f"telegram|{chat_id}|{topic_id}|{sender_name}|{ts}|{body}")
        att_list = attachments or []
        react_list = reactions or []

        with self._connect() as conn:
            chat_row = conn.execute("SELECT chat_type, title FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
            eff_chat_type = chat_row["chat_type"] if chat_row else chat_type
            chat_title = chat_row["title"] if chat_row else ""

            existing = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
            if existing:
                old_body = existing["body"] or ""
                history = json.loads(existing["edit_history_json"] or "[]")
                if body and body != old_body:
                    history.append({"text": old_body, "captured_at": now})
                conn.execute(
                    """
                    UPDATE messages
                    SET body=?, edit_history_json=?, attachments_json=?, reactions_json=?,
                        views_count=?, sha256=?, updated_at=?
                    WHERE message_id=?
                    """,
                    (
                        body or old_body,
                        json.dumps(history),
                        json.dumps(att_list or json.loads(existing["attachments_json"] or "[]")),
                        json.dumps(react_list or json.loads(existing["reactions_json"] or "[]")),
                        max(int(views_count or 0), int(existing["views_count"] or 0)),
                        digest,
                        now,
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO messages (
                        message_id, chat_id, topic_id, account_id, external_message_id,
                        reply_to_message_id, sender_name, sender_id, sender_username, direction,
                        body, original_text, edit_history_json, forward_from, views_count,
                        attachments_json, reactions_json, sent_at, deleted_remotely_at,
                        source, sha256, raw_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        chat_id,
                        topic_id,
                        account_id,
                        external_message_id,
                        reply_to_message_id,
                        sender_name,
                        sender_id,
                        sender_username,
                        direction,
                        body,
                        body,
                        forward_from,
                        int(views_count or 0),
                        json.dumps(att_list),
                        json.dumps(react_list),
                        ts,
                        source,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        now,
                    ),
                )
                conn.execute(
                    "UPDATE chats SET last_message_at=?, last_snippet=?, updated_at=? WHERE chat_id=?",
                    (ts, body[:240], now, chat_id),
                )
                if topic_id:
                    conn.execute(
                        "UPDATE topics SET message_count = message_count + 1, last_message_at=?, updated_at=? WHERE topic_id=?",
                        (ts, now, topic_id),
                    )
            self._upsert_fts(
                conn,
                item_type="message",
                item_id=mid,
                chat_type=eff_chat_type,
                chat_id=chat_id,
                account_id=account_id,
                author=sender_name or sender_username,
                title=chat_title,
                body=body,
                timestamp=ts,
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        self._evaluate_watch_rules(chat_type=eff_chat_type, chat_title=chat_title, sender=sender_name, text=body)
        return self._message_row(row)

    def mark_message_deleted_remotely(self, message_id: str) -> bool:
        """Preserve chain-of-custody when a Telegram message is deleted remotely."""
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE messages SET deleted_remotely_at = ?, updated_at = ? WHERE message_id = ?",
                (now, now, message_id),
            )
            return cur.rowcount > 0

    def get_messages(
        self,
        chat_id: str,
        *,
        topic_id: str | None = None,
        limit: int = 100,
        policy: TelegramPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM messages WHERE chat_id = ?"
        params: list[Any] = [chat_id]
        if topic_id:
            sql += " AND topic_id = ?"
            params.append(topic_id)
        sql += " ORDER BY sent_at DESC, created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._connect() as conn:
            chat_row = conn.execute("SELECT chat_type, title FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
            ctype = chat_row["chat_type"] if chat_row else ""
            ctitle = chat_row["title"] if chat_row else ""
            if ctype:
                pol.assert_chat_type_allowed(ctype)
            pol.assert_allowed(chat_id=chat_id, chat_title=ctitle)
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                chat_id=r["chat_id"],
                topic_id=r["topic_id"],
                user=r["sender_name"] or r["sender_username"],
                text=r["body"],
            ):
                continue
            d = self._message_row(r)
            d["body"] = pol.redact_text(d["body"])
            d["original_text"] = pol.redact_text(d["original_text"])
            out.append(d)
        return out

    def _message_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "message_id": r["message_id"],
            "chat_id": r["chat_id"],
            "topic_id": r["topic_id"],
            "account_id": r["account_id"],
            "external_message_id": r["external_message_id"],
            "reply_to_message_id": r["reply_to_message_id"],
            "sender_name": r["sender_name"],
            "sender_id": r["sender_id"],
            "sender_username": r["sender_username"],
            "direction": r["direction"],
            "body": r["body"],
            "original_text": r["original_text"],
            "edit_history": json.loads(r["edit_history_json"] or "[]"),
            "forward_from": r["forward_from"],
            "views_count": int(r["views_count"] or 0),
            "attachments": json.loads(r["attachments_json"] or "[]"),
            "reactions": json.loads(r["reactions_json"] or "[]"),
            "sent_at": r["sent_at"],
            "deleted_remotely_at": r["deleted_remotely_at"],
            "source": r["source"],
            "sha256": r["sha256"],
        }

    def upsert_media(
        self,
        *,
        chat_id: str,
        message_id: str = "",
        account_id: str = "",
        media_type: str = "document",
        file_id: str = "",
        file_unique_id: str = "",
        file_name: str = "",
        mime_type: str = "",
        file_size: int = 0,
        width: int = 0,
        height: int = 0,
        duration_seconds: int = 0,
        local_path: str = "",
        sha256: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        eff_sha = sha256
        if not eff_sha and local_path:
            lp = Path(local_path)
            if lp.is_file():
                eff_sha = _sha256_file(lp)
                if not file_size:
                    file_size = lp.stat().st_size
        mid = (
            f"tgmed_{file_unique_id}"
            if file_unique_id
            else f"tgmed_{_sha256_text(f'{chat_id}|{message_id}|{file_id}|{file_name}|{local_path}')[:16]}"
        )
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM media_items WHERE media_id = ?", (mid,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE media_items
                    SET file_name=?, mime_type=?, file_size=?, local_path=?, sha256=?, metadata_json=?
                    WHERE media_id=?
                    """,
                    (
                        file_name or existing["file_name"],
                        mime_type or existing["mime_type"],
                        int(file_size or existing["file_size"] or 0),
                        local_path or existing["local_path"],
                        eff_sha or existing["sha256"],
                        json.dumps(metadata or json.loads(existing["metadata_json"] or "{}")),
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO media_items (
                        media_id, message_id, chat_id, account_id, media_type, file_id, file_unique_id,
                        file_name, mime_type, file_size, width, height, duration_seconds, local_path,
                        sha256, metadata_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        message_id,
                        chat_id,
                        account_id,
                        media_type,
                        file_id,
                        file_unique_id,
                        file_name,
                        mime_type,
                        int(file_size or 0),
                        int(width or 0),
                        int(height or 0),
                        int(duration_seconds or 0),
                        local_path,
                        eff_sha,
                        json.dumps(metadata or {}),
                        now,
                    ),
                )
            self._upsert_fts(
                conn,
                item_type="media",
                item_id=mid,
                chat_type="media",
                chat_id=chat_id,
                account_id=account_id,
                author=media_type,
                title=file_name or media_type,
                body=f"{media_type} {file_name} {mime_type} {local_path}".strip(),
                timestamp=now,
            )
            row = conn.execute("SELECT * FROM media_items WHERE media_id = ?", (mid,)).fetchone()
        return self._media_row(row)

    def list_media(
        self,
        *,
        chat_id: str | None = None,
        media_type: str | None = None,
        limit: int = 100,
        policy: TelegramPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM media_items WHERE 1=1"
        params: list[Any] = []
        if chat_id:
            sql += " AND chat_id = ?"
            params.append(chat_id)
        if media_type:
            sql += " AND media_type = ?"
            params.append(media_type.strip().lower())
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], chat_id=r["chat_id"], text=r["file_name"]):
                continue
            out.append(self._media_row(r))
        return out

    def _media_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "media_id": r["media_id"],
            "message_id": r["message_id"],
            "chat_id": r["chat_id"],
            "account_id": r["account_id"],
            "media_type": r["media_type"],
            "file_id": r["file_id"],
            "file_unique_id": r["file_unique_id"],
            "file_name": r["file_name"],
            "mime_type": r["mime_type"],
            "file_size": int(r["file_size"] or 0),
            "width": int(r["width"] or 0),
            "height": int(r["height"] or 0),
            "duration_seconds": int(r["duration_seconds"] or 0),
            "local_path": r["local_path"],
            "sha256": r["sha256"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
        }

    # ── FTS5 Search ──────────────────────────────────────────────────────────

    def search(
        self,
        query: str,
        *,
        chat_type: str | None = None,
        item_type: str | None = None,
        limit: int = 30,
        policy: TelegramPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        if chat_type:
            pol.assert_chat_type_allowed(chat_type)
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        safe_tokens = [tok.strip().strip('"') for tok in clean_q.split() if tok.strip()]
        fts_expr = " ".join(f'"{t}"' for t in safe_tokens) if safe_tokens else f'"{clean_q}"'
        sql = """
            SELECT item_type, item_id, chat_type, chat_id, account_id, author, title, body, timestamp,
                   bm25(vault_fts) AS rank
            FROM vault_fts
            WHERE vault_fts MATCH ?
        """
        params: list[Any] = [fts_expr]
        if chat_type:
            sql += " AND chat_type = ?"
            params.append(chat_type.strip().lower())
        if item_type:
            sql += " AND item_type = ?"
            params.append(item_type.strip().lower())
        sql += " ORDER BY rank LIMIT ?"
        params.append(max(1, min(int(limit) * 2, 200)))

        rows: list[sqlite3.Row] = []
        with self._connect() as conn:
            try:
                rows = conn.execute(sql, params).fetchall()
            except sqlite3.OperationalError:
                like = f"%{clean_q}%"
                fb_sql = """
                    SELECT item_type, item_id, chat_type, chat_id, account_id, author, title, body, timestamp, 0.0 AS rank
                    FROM vault_fts
                    WHERE (body LIKE ? OR title LIKE ? OR author LIKE ?)
                """
                fb_params: list[Any] = [like, like, like]
                if chat_type:
                    fb_sql += " AND chat_type = ?"
                    fb_params.append(chat_type.strip().lower())
                if item_type:
                    fb_sql += " AND item_type = ?"
                    fb_params.append(item_type.strip().lower())
                fb_sql += " LIMIT ?"
                fb_params.append(max(1, min(int(limit) * 2, 200)))
                rows = conn.execute(fb_sql, fb_params).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            if r["chat_type"] in SUPPORTED_CHAT_TYPES and not pol.is_chat_type_allowed(r["chat_type"]):
                continue
            if pol.is_ignored(
                account_id=r["account_id"],
                chat_id=r["chat_id"],
                chat_title=r["title"],
                user=r["author"],
                text=r["body"],
            ):
                continue
            results.append(
                {
                    "item_type": r["item_type"],
                    "item_id": r["item_id"],
                    "chat_type": r["chat_type"],
                    "chat_id": r["chat_id"],
                    "account_id": r["account_id"],
                    "author": r["author"],
                    "title": r["title"],
                    "snippet": pol.redact_text(r["body"])[:400],
                    "timestamp": r["timestamp"],
                }
            )
            if len(results) >= limit:
                break
        return results

    # ── Drafts ───────────────────────────────────────────────────────────────

    def save_draft(
        self,
        *,
        chat_id: str = "",
        topic_id: str = "",
        account_id: str = "",
        kind: str = "message",
        target_label: str = "",
        reply_to_message_id: str = "",
        body: str = "",
        media_paths: list[str] | None = None,
        parse_mode: str = "",
        status: str = "draft",
        draft_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        did = draft_id or f"tgdraft_{uuid.uuid4().hex[:12]}"
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE drafts
                    SET chat_id=?, topic_id=?, account_id=?, kind=?, target_label=?, reply_to_message_id=?,
                        body=?, media_paths_json=?, parse_mode=?, status=?, last_preview_at=?,
                        metadata_json=?, updated_at=?
                    WHERE draft_id=?
                    """,
                    (
                        chat_id or existing["chat_id"],
                        topic_id or existing["topic_id"],
                        account_id or existing["account_id"],
                        kind or existing["kind"],
                        target_label or existing["target_label"],
                        reply_to_message_id or existing["reply_to_message_id"],
                        body if body is not None else existing["body"],
                        json.dumps(media_paths if media_paths is not None else json.loads(existing["media_paths_json"] or "[]")),
                        parse_mode or existing["parse_mode"],
                        status or existing["status"],
                        now if status == "previewed" else existing["last_preview_at"],
                        json.dumps(metadata or json.loads(existing["metadata_json"] or "{}")),
                        now,
                        did,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO drafts (
                        draft_id, account_id, kind, chat_id, topic_id, target_label,
                        reply_to_message_id, body, media_paths_json, parse_mode, status,
                        last_preview_at, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        did,
                        account_id,
                        kind,
                        chat_id,
                        topic_id,
                        target_label,
                        reply_to_message_id,
                        body,
                        json.dumps(media_paths or []),
                        parse_mode,
                        status,
                        now if status == "previewed" else "",
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._draft_row(row)

    def list_drafts(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        sql = "SELECT * FROM drafts WHERE 1=1"
        params: list[Any] = []
        if status:
            sql += " AND status = ?"
            params.append(status.strip().lower())
        sql += " ORDER BY updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._draft_row(r) for r in rows]

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    def _draft_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "draft_id": r["draft_id"],
            "account_id": r["account_id"],
            "kind": r["kind"],
            "chat_id": r["chat_id"],
            "topic_id": r["topic_id"],
            "target_label": r["target_label"],
            "reply_to_message_id": r["reply_to_message_id"],
            "body": r["body"],
            "media_paths": json.loads(r["media_paths_json"] or "[]"),
            "parse_mode": r["parse_mode"],
            "status": r["status"],
            "last_preview_at": r["last_preview_at"],
            "published_external_id": r["published_external_id"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Watch Rules ──────────────────────────────────────────────────────────

    def add_watch_rule(
        self,
        *,
        name: str,
        chat_type: str = "all",
        chat_filter: str = "",
        keyword: str = "",
        sender_filter: str = "",
        action: str = "notify_agent_board",
    ) -> dict[str, Any]:
        rid = f"tgwatch_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (rule_id, name, chat_type, chat_filter, keyword, sender_filter, action, enabled, hits_count, last_hit_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, '', ?)
                """,
                (rid, name, chat_type.lower(), chat_filter, keyword, sender_filter, action, now),
            )
            row = conn.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rid,)).fetchone()
        return self._watch_row(row)

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
        return [self._watch_row(r) for r in rows]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled = ? WHERE rule_id = ?", (1 if enabled else 0, rule_id))
            return cur.rowcount > 0

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def _evaluate_watch_rules(self, *, chat_type: str, chat_title: str, sender: str, text: str) -> list[dict[str, Any]]:
        now = _utc_now()
        low_text = (text or "").lower()
        low_sender = (sender or "").lower()
        low_chat = (chat_title or "").lower()
        matched: list[dict[str, Any]] = []
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules WHERE enabled = 1").fetchall()
            for r in rows:
                rule_ct = (r["chat_type"] or "all").lower()
                if rule_ct != "all" and rule_ct != chat_type.lower():
                    continue
                cf = (r["chat_filter"] or "").strip().lower()
                kw = (r["keyword"] or "").strip().lower()
                sf = (r["sender_filter"] or "").strip().lower()
                if not cf and not kw and not sf:
                    continue
                if cf and cf not in low_chat:
                    continue
                if kw and kw not in low_text:
                    continue
                if sf and sf not in low_sender:
                    continue
                conn.execute(
                    "UPDATE watch_rules SET hits_count = hits_count + 1, last_hit_at = ? WHERE rule_id = ?",
                    (now, r["rule_id"]),
                )
                matched.append(self._watch_row(r))
        return matched

    def _watch_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "rule_id": r["rule_id"],
            "name": r["name"],
            "chat_type": r["chat_type"],
            "chat_filter": r["chat_filter"],
            "keyword": r["keyword"],
            "sender_filter": r["sender_filter"],
            "action": r["action"],
            "enabled": bool(r["enabled"]),
            "hits_count": int(r["hits_count"] or 0),
            "last_hit_at": r["last_hit_at"],
            "created_at": r["created_at"],
        }

    # ── Audit Log & Stats ────────────────────────────────────────────────────

    def record_audit(
        self,
        *,
        action: str,
        chat_type: str = "",
        account_id: str = "",
        dry_run: bool = True,
        status: str = "ok",
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = f"tgaud_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        details_json = json.dumps(details or {}, default=str)
        sha = _sha256_text(f"{action}|{chat_type}|{account_id}|{dry_run}|{status}|{summary}|{now}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (audit_id, action, chat_type, account_id, dry_run, status, summary, sha256, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, action, chat_type, account_id, 1 if dry_run else 0, status, summary, sha, details_json, now),
            )
        return {"audit_id": aid, "action": action, "status": status, "dry_run": dry_run, "sha256": sha, "created_at": now}

    def list_audit_log(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 300)),),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "action": r["action"],
                "chat_type": r["chat_type"],
                "account_id": r["account_id"],
                "dry_run": bool(r["dry_run"]),
                "status": r["status"],
                "summary": r["summary"],
                "sha256": r["sha256"],
                "details": json.loads(r["details_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            counts = {}
            for tbl in ("accounts", "chats", "topics", "messages", "media_items", "drafts", "watch_rules", "audit_log"):
                counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            by_type: dict[str, dict[str, int]] = {}
            for ct in SUPPORTED_CHAT_TYPES:
                ch_c = int(conn.execute("SELECT COUNT(*) FROM chats WHERE chat_type = ?", (ct,)).fetchone()[0])
                msg_c = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM messages m JOIN chats c ON m.chat_id = c.chat_id WHERE c.chat_type = ?",
                        (ct,),
                    ).fetchone()[0]
                )
                by_type[ct] = {"chats": ch_c, "messages": msg_c}
        return {
            "db_path": str(self.db_path),
            "counts": counts,
            "by_chat_type": by_type,
        }

    # ── SHA-256 Verified Export Bundle ───────────────────────────────────────

    def export_archive_bundle(
        self,
        *,
        chat_type: str | None = None,
        chat_id: str | None = None,
        output_dir: Path | None = None,
        label: str = "telegram-archive",
        policy: TelegramPolicy | None = None,
    ) -> dict[str, Any]:
        pol = self._policy(policy)
        if chat_type:
            pol.assert_chat_type_allowed(chat_type)
        base_out = ensure_private_dir(output_dir or get_default_exports_dir())
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_lbl = "".join(c for c in label if c.isalnum() or c in ("-", "_"))[:40] or "telegram-archive"
        bundle_dir = ensure_private_dir(base_out / f"{safe_lbl}-{stamp}")

        chats = self.list_chats(chat_type=chat_type, limit=500, policy=pol)
        if chat_id:
            chats = [c for c in chats if c["chat_id"] == chat_id]
        chat_ids = {c["chat_id"] for c in chats}
        topics = [t for t in self.list_topics(limit=500, policy=pol) if not chat_ids or t["chat_id"] in chat_ids]

        messages: list[dict[str, Any]] = []
        for c in chats:
            messages.extend(self.get_messages(c["chat_id"], limit=1000, policy=pol))
        media = [m for m in self.list_media(limit=500, policy=pol) if not chat_ids or m["chat_id"] in chat_ids]

        archive_obj = {
            "exported_at": _utc_now(),
            "chat_type_filter": chat_type or "all",
            "chats": chats,
            "topics": topics,
            "messages": messages,
            "media": media,
        }
        json_path = bundle_dir / "archive.json"
        json_path.write_text(json.dumps(archive_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        csv_path = bundle_dir / "messages.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["message_id", "chat_id", "topic_id", "sender_name", "sent_at", "body", "sha256"])
            for m in messages:
                writer.writerow([m["message_id"], m["chat_id"], m["topic_id"], m["sender_name"], m["sent_at"], m["body"], m["sha256"]])

        media_csv_path = bundle_dir / "media.csv"
        with media_csv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["media_id", "chat_id", "message_id", "media_type", "file_name", "mime_type", "file_size", "sha256"])
            for med in media:
                writer.writerow([med["media_id"], med["chat_id"], med["message_id"], med["media_type"], med["file_name"], med["mime_type"], med["file_size"], med["sha256"]])

        md_lines = [
            f"# Roshi's Telegram Archive Bundle ({stamp})",
            "",
            f"- Chat Type Filter: `{chat_type or 'all'}`",
            f"- Chats: {len(chats)} | Forum Topics: {len(topics)} | Messages: {len(messages)} | Media Items: {len(media)}",
            "",
            "## Messages",
            "",
        ]
        for m in messages[:200]:
            md_lines.append(f"- **[{m['sent_at']}] {m['sender_name'] or 'Telegram'}**: {m['body']}")
        md_path = bundle_dir / "ARCHIVE.md"
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        manifest = {
            "service": "roshi-telegram-mcp",
            "exported_at": _utc_now(),
            "counts": {"chats": len(chats), "topics": len(topics), "messages": len(messages), "media": len(media)},
            "files": [
                {"name": fp.name, "bytes": fp.stat().st_size, "sha256": _sha256_file(fp)}
                for fp in (json_path, csv_path, media_csv_path, md_path)
            ],
        }
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        self.record_audit(
            action="export_archive_bundle",
            chat_type=chat_type or "all",
            dry_run=False,
            status="exported",
            summary=f"Exported {len(messages)} messages, {len(media)} media items to {bundle_dir.name}",
            details={"bundle_dir": str(bundle_dir)},
        )
        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "manifest_path": str(manifest_path),
            "manifest": manifest,
        }
