"""Official Telegram Bot API & Encrypted User Session (MTProto) client for Roshi's Telegram MCP.

Supports:
  - DPAPI / PBKDF2-HMAC-SHA256 encrypted credential storage under
    `<TWiN/Roshi-MCP>/telegram/state/tokens/<account_id>.enc.json` (`0600` on POSIX).
  - Telegram Bot API (`https://api.telegram.org/bot<token>/<method>`):
      `getMe`, `getUpdates`, `getChat`, `sendMessage`, `sendPhoto`, `sendDocument`,
      `editMessageText`, `deleteMessage`, `pinChatMessage`, `setMessageReaction`,
      `createForumTopic` (with full `message_thread_id` forum topic support!).
  - Optional MTProto user session credentials (`api_id`, `api_hash`, `session_string`)
    encrypted identically at rest; integrates cleanly when optional `telethon` is installed.
  - Strict token scrubbing on all logs/errors + mandatory `dry_run=True` preview before any send/mutation.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

import httpx

from .config import (
    TELEGRAM_BOT_API_BASE,
    ensure_private_dir,
    get_default_config_dir,
    mask_secret,
)
from .crypto import read_encrypted_json, write_encrypted_json
from .policy import TelegramPolicy, load_policy
from .vault import TelegramVault

_TOKEN_SCRUB_RE = re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{24,}\b")


def _scrub_tokens(text: str) -> str:
    return _TOKEN_SCRUB_RE.sub("[REDACTED-TG-BOT-TOKEN]", str(text or ""))


def _tokens_dir(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return ensure_private_dir(base / "tokens")


def _safe_account_filename(account_id: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", (account_id or "default").strip()).strip("_")
    return f"{clean or 'default'}.enc.json"


def store_telegram_bot_credentials(
    *,
    account_id: str,
    bot_token: str,
    display_name: str = "",
    handle: str = "",
    vault: TelegramVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store a Telegram Bot API token locally (never returned in plaintext)."""
    tok = str(bot_token or "").strip()
    if not tok or ":" not in tok:
        raise ValueError("bot_token must be a valid Telegram BotFather token (e.g. '123456:ABC...').")
    aid = (account_id or f"bot_api:{tok.split(':', 1)[0]}").strip()
    dest = _tokens_dir(config_dir) / _safe_account_filename(aid)
    write_encrypted_json(
        dest,
        {
            "account_id": aid,
            "mode": "bot_api",
            "bot_token": tok,
        },
        config_dir=config_dir,
    )
    v = vault or TelegramVault(config_dir=config_dir)
    acct = v.upsert_account(
        account_id=aid,
        connection_mode="bot_api",
        account_type="bot",
        handle=handle,
        display_name=display_name or handle or f"Telegram Bot ({aid})",
        external_id=tok.split(":", 1)[0],
        token_configured=True,
        token_preview=tok,
        status="configured",
    )
    return {
        "status": "stored",
        "account_id": aid,
        "account_type": "bot",
        "token_configured": True,
        "token_preview": mask_secret(tok),
        "storage_path": str(dest),
        "account": acct,
    }


def store_telegram_user_session(
    *,
    account_id: str,
    api_id: int,
    api_hash: str,
    session_string: str,
    phone_hint: str = "",
    display_name: str = "",
    handle: str = "",
    vault: TelegramVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store optional MTProto user session credentials (api_id, api_hash, session_string)."""
    ahash = str(api_hash or "").strip()
    sstr = str(session_string or "").strip()
    if not int(api_id or 0) or not ahash or not sstr:
        raise ValueError("api_id, api_hash, and session_string are required.")
    aid = (account_id or "mtproto_user:default").strip()
    dest = _tokens_dir(config_dir) / _safe_account_filename(aid)
    write_encrypted_json(
        dest,
        {
            "account_id": aid,
            "mode": "mtproto_user",
            "api_id": int(api_id),
            "api_hash": ahash,
            "session_string": sstr,
            "phone_hint": phone_hint,
        },
        config_dir=config_dir,
    )
    v = vault or TelegramVault(config_dir=config_dir)
    acct = v.upsert_account(
        account_id=aid,
        connection_mode="mtproto_user",
        account_type="user",
        handle=handle,
        display_name=display_name or handle or f"Telegram User ({aid})",
        token_configured=True,
        token_preview=sstr,
        status="configured",
        metadata={"api_id": int(api_id), "phone_hint": mask_secret(phone_hint) if phone_hint else ""},
    )
    return {
        "status": "stored",
        "account_id": aid,
        "account_type": "user",
        "token_configured": True,
        "session_preview": mask_secret(sstr),
        "storage_path": str(dest),
        "account": acct,
    }


def load_telegram_credentials(account_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    dest = _tokens_dir(config_dir) / _safe_account_filename(account_id)
    if not dest.is_file():
        raise FileNotFoundError(f"No encrypted Telegram credentials stored for account_id={account_id!r}.")
    return read_encrypted_json(dest, config_dir=config_dir)


def _normalize_bot_chat_type(raw_type: str | None, *, is_forum: bool = False) -> str:
    t = str(raw_type or "private").strip().lower()
    if is_forum:
        return "forum"
    if t in ("private", "group", "supergroup", "channel"):
        return t
    return "group"


def _ts_epoch(val: Any) -> str:
    if isinstance(val, (int, float)) and val > 0:
        return dt.datetime.fromtimestamp(float(val), tz=dt.timezone.utc).isoformat()
    return dt.datetime.now(dt.timezone.utc).isoformat()


class TelegramBotClient:
    """Official Telegram Bot API client backed by DPAPI/PBKDF2 encrypted tokens and TelegramVault."""

    def __init__(
        self,
        *,
        vault: TelegramVault | None = None,
        config_dir: Path | None = None,
        policy: TelegramPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or TelegramVault(config_dir=config_dir)
        self._policy_override = policy
        self._transport = transport

    def _policy(self) -> TelegramPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _call(
        self,
        bot_token: str,
        method: str,
        *,
        payload: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
        timeout: float = 25.0,
    ) -> Any:
        url = f"{TELEGRAM_BOT_API_BASE}/bot{bot_token}/{method}"
        try:
            with httpx.Client(timeout=timeout, transport=self._transport) as client:
                if files:
                    resp = client.post(url, data=payload or {}, files=files)
                else:
                    resp = client.post(url, json=payload or {})
            data = resp.json()
        except Exception as exc:
            raise RuntimeError(_scrub_tokens(f"Telegram Bot API request {method} failed: {exc}")) from exc
        if not isinstance(data, dict) or not data.get("ok"):
            desc = _scrub_tokens(str((data or {}).get("description") or f"HTTP {resp.status_code}"))
            raise RuntimeError(f"Telegram Bot API {method} error: {desc}")
        return data.get("result")

    def verify_account(self, account_id: str) -> dict[str, Any]:
        creds = load_telegram_credentials(account_id, self.config_dir)
        if creds.get("mode") == "mtproto_user":
            try:
                import telethon  # type: ignore[import-not-found]
                has_telethon = bool(telethon)
            except ImportError:
                has_telethon = False
            return {
                "status": "configured",
                "mode": "mtproto_user",
                "account_id": account_id,
                "telethon_installed": has_telethon,
                "api_id": creds.get("api_id"),
            }
        me = self._call(str(creds["bot_token"]), "getMe")
        uname = str(me.get("username") or "")
        name = str(me.get("first_name") or uname or account_id)
        acct = self.vault.upsert_account(
            account_id=account_id,
            connection_mode="bot_api",
            account_type="bot",
            handle=f"@{uname}" if uname else "",
            display_name=name,
            external_id=str(me.get("id") or ""),
            token_configured=True,
            status="connected",
            metadata={"can_join_groups": bool(me.get("can_join_groups")), "supports_inline_queries": bool(me.get("supports_inline_queries"))},
        )
        return {"status": "verified", "mode": "bot_api", "bot": me, "account": acct}

    def sync_updates(
        self,
        account_id: str,
        *,
        limit: int = 50,
        offset: int | None = None,
    ) -> dict[str, Any]:
        creds = load_telegram_credentials(account_id, self.config_dir)
        if creds.get("mode") != "bot_api":
            return {
                "status": "mtproto_optional_dependency",
                "account_id": account_id,
                "message": "Install optional `telethon` extra (`pip install roshi-telegram-mcp[mtproto]`) or sync via TWiN's Bridge on web.telegram.org.",
            }

        acct = self.vault.get_account(account_id)
        eff_offset = offset if offset is not None else ((acct or {}).get("last_update_offset") or 0)
        updates = self._call(
            str(creds["bot_token"]),
            "getUpdates",
            payload={
                "offset": int(eff_offset) if eff_offset else None,
                "limit": max(1, min(int(limit), 100)),
                "timeout": 0,
                "allowed_updates": ["message", "edited_message", "channel_post", "edited_channel_post"],
            },
        ) or []

        synced = {"chats": 0, "topics": 0, "messages": 0, "media": 0}
        seen_chats: set[str] = set()
        max_uid = int(eff_offset or 0)
        pol = self._policy()

        for upd in updates:
            if not isinstance(upd, dict):
                continue
            uid = int(upd.get("update_id") or 0)
            if uid >= max_uid:
                max_uid = uid + 1
            msg = (
                upd.get("message")
                or upd.get("edited_message")
                or upd.get("channel_post")
                or upd.get("edited_channel_post")
            )
            if not isinstance(msg, dict):
                continue
            chat_obj = msg.get("chat") or {}
            ext_cid = str(chat_obj.get("id") or "")
            is_forum = bool(chat_obj.get("is_forum")) or bool(msg.get("is_topic_message"))
            ctype = _normalize_bot_chat_type(chat_obj.get("type"), is_forum=is_forum)
            if not pol.is_chat_type_allowed(ctype):
                continue
            title = str(
                chat_obj.get("title")
                or " ".join(x for x in (chat_obj.get("first_name"), chat_obj.get("last_name")) if x)
                or chat_obj.get("username")
                or ext_cid
            ).strip()
            chat_row = self.vault.upsert_chat(
                chat_type=ctype,
                account_id=account_id,
                external_chat_id=ext_cid,
                title=title,
                username=str(chat_obj.get("username") or ""),
                is_forum=is_forum,
            )
            if chat_row["chat_id"] not in seen_chats:
                seen_chats.add(chat_row["chat_id"])
                synced["chats"] += 1

            topic_id = ""
            ext_tid = msg.get("message_thread_id")
            if ext_tid:
                topic_title = f"Topic {ext_tid}"
                if isinstance(msg.get("reply_to_message"), dict):
                    ftc = msg["reply_to_message"].get("forum_topic_created") or {}
                    if ftc.get("name"):
                        topic_title = str(ftc["name"])
                t_row = self.vault.upsert_topic(
                    chat_id=chat_row["chat_id"],
                    external_thread_id=str(ext_tid),
                    title=topic_title,
                    account_id=account_id,
                    last_message_at=_ts_epoch(msg.get("date")),
                )
                topic_id = t_row["topic_id"]
                synced["topics"] += 1

            frm = msg.get("from") or msg.get("sender_chat") or {}
            sender_name = str(
                frm.get("title")
                or " ".join(x for x in (frm.get("first_name"), frm.get("last_name")) if x)
                or frm.get("username")
                or ""
            ).strip()
            body = str(msg.get("text") or msg.get("caption") or "").strip()

            attachments: list[dict[str, Any]] = []
            media_entries: list[tuple[str, dict[str, Any]]] = []
            if isinstance(msg.get("photo"), list) and msg["photo"]:
                best = msg["photo"][-1]
                if isinstance(best, dict):
                    media_entries.append(("photo", best))
            for mkey in ("document", "video", "voice", "audio", "sticker", "animation", "video_note"):
                if isinstance(msg.get(mkey), dict):
                    media_entries.append((mkey, msg[mkey]))

            for mtype, mobj in media_entries:
                attachments.append(
                    {
                        "media_type": mtype,
                        "file_id": str(mobj.get("file_id") or ""),
                        "file_unique_id": str(mobj.get("file_unique_id") or ""),
                        "file_name": str(mobj.get("file_name") or ""),
                        "mime_type": str(mobj.get("mime_type") or ""),
                        "file_size": int(mobj.get("file_size") or 0),
                    }
                )
            if not body and attachments:
                body = f"[{attachments[0]['media_type']}: {attachments[0].get('file_name') or attachments[0].get('file_unique_id') or 'attachment'}]"

            if not body and not attachments:
                continue

            msg_row = self.vault.upsert_message(
                chat_id=chat_row["chat_id"],
                topic_id=topic_id,
                account_id=account_id,
                external_message_id=str(msg.get("message_id") or ""),
                reply_to_message_id=str((msg.get("reply_to_message") or {}).get("message_id") or ""),
                sender_name=sender_name,
                sender_id=str(frm.get("id") or ""),
                sender_username=str(frm.get("username") or ""),
                body=body,
                attachments=attachments,
                sent_at=_ts_epoch(msg.get("date")),
                source="bot_api",
                raw=msg,
                chat_type=ctype,
            )
            synced["messages"] += 1
            for mtype, mobj in media_entries:
                self.vault.upsert_media(
                    chat_id=chat_row["chat_id"],
                    message_id=msg_row["message_id"],
                    account_id=account_id,
                    media_type=mtype,
                    file_id=str(mobj.get("file_id") or ""),
                    file_unique_id=str(mobj.get("file_unique_id") or ""),
                    file_name=str(mobj.get("file_name") or ""),
                    mime_type=str(mobj.get("mime_type") or ""),
                    file_size=int(mobj.get("file_size") or 0),
                    width=int(mobj.get("width") or 0),
                    height=int(mobj.get("height") or 0),
                    duration_seconds=int(mobj.get("duration") or 0),
                )
                synced["media"] += 1

        self.vault.mark_account_synced(account_id, update_offset=max_uid)
        self.vault.record_audit(
            action="sync_bot_updates",
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Synced {synced['messages']} messages across {synced['chats']} chats via Bot API",
            details=synced,
        )
        return {"status": "synced", "mode": "bot_api", "account_id": account_id, "next_offset": max_uid, "synced": synced}

    def send_message(
        self,
        *,
        account_id: str,
        chat_id: str,
        body: str,
        topic_id: str | int | None = None,
        reply_to_message_id: str | int | None = None,
        parse_mode: str = "",
        media_path: str = "",
        media_type: str = "document",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Dry-run-gated Telegram Bot API send (text, photo, or document; supports forum topics)."""
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_telegram_message",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            chat_id=str(chat_id),
            topic_id=str(topic_id or ""),
        )
        if dry_run:
            draft = self.vault.save_draft(
                account_id=account_id,
                chat_id=str(chat_id),
                topic_id=str(topic_id or ""),
                target_label=str(chat_id),
                reply_to_message_id=str(reply_to_message_id or ""),
                body=body,
                media_paths=[media_path] if media_path else [],
                parse_mode=parse_mode,
                status="previewed",
            )
            self.vault.record_audit(
                action="send_telegram_message",
                account_id=account_id,
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview staged for Telegram chat {chat_id}",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {
                    "account_id": account_id,
                    "chat_id": str(chat_id),
                    "topic_id": str(topic_id or ""),
                    "reply_to_message_id": str(reply_to_message_id or ""),
                    "body": body,
                    "media_path": media_path,
                    "parse_mode": parse_mode,
                },
                "instruction": "Confirm exact chat_id, topic_id, and text with the user, then re-call with dry_run=False, confirm=True.",
            }

        creds = load_telegram_credentials(account_id, self.config_dir)
        token = str(creds["bot_token"])
        payload: dict[str, Any] = {"chat_id": str(chat_id)}
        if topic_id:
            payload["message_thread_id"] = int(str(topic_id).split(":")[-1])
        if reply_to_message_id:
            payload["reply_to_message_id"] = int(reply_to_message_id)
        if parse_mode:
            payload["parse_mode"] = parse_mode

        if media_path:
            mp = Path(media_path).expanduser().resolve()
            if not mp.is_file():
                raise FileNotFoundError(f"Media file not found: {mp}")
            mtype = (media_type or "document").strip().lower()
            method = "sendPhoto" if mtype == "photo" else "sendDocument"
            field_name = "photo" if mtype == "photo" else "document"
            if body:
                payload["caption"] = body
            with mp.open("rb") as fh:
                res = self._call(token, method, payload=payload, files={field_name: (mp.name, fh)})
        else:
            payload["text"] = body
            res = self._call(token, "sendMessage", payload=payload)

        self.vault.record_audit(
            action="send_telegram_message",
            account_id=account_id,
            dry_run=False,
            status="sent",
            summary=f"Sent Telegram Bot API message to {chat_id}",
            details={"message_id": (res or {}).get("message_id")},
        )
        return {"status": "sent", "mode": "bot_api", "result": res}

    def manage_message(
        self,
        *,
        action: str,
        account_id: str,
        chat_id: str,
        message_id: int | str,
        new_text: str = "",
        emoji: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Dry-run-gated Telegram message mutation (`edit` | `delete` | `pin` | `react`)."""
        act = action.strip().lower()
        if act not in ("edit", "delete", "pin", "react"):
            raise ValueError("action must be one of 'edit', 'delete', 'pin', 'react'.")
        pol = self._policy()
        pol.assert_mutation_allowed(
            f"telegram_{act}",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            chat_id=str(chat_id),
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "preview": {"action": act, "chat_id": str(chat_id), "message_id": str(message_id), "new_text": new_text, "emoji": emoji},
                "instruction": "Confirm exact action and target message, then re-call with dry_run=False, confirm=True.",
            }

        creds = load_telegram_credentials(account_id, self.config_dir)
        token = str(creds["bot_token"])
        mid = int(message_id)
        if act == "edit":
            res = self._call(token, "editMessageText", payload={"chat_id": str(chat_id), "message_id": mid, "text": new_text})
        elif act == "delete":
            res = self._call(token, "deleteMessage", payload={"chat_id": str(chat_id), "message_id": mid})
        elif act == "pin":
            res = self._call(token, "pinChatMessage", payload={"chat_id": str(chat_id), "message_id": mid})
        else:
            res = self._call(
                token,
                "setMessageReaction",
                payload={"chat_id": str(chat_id), "message_id": mid, "reaction": [{"type": "emoji", "emoji": emoji or "👍"}]},
            )
        self.vault.record_audit(
            action=f"telegram_{act}",
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Executed {act} on Telegram message {mid} in {chat_id}",
        )
        return {"status": "ok", "action": act, "result": res}

    def create_forum_topic(
        self,
        *,
        account_id: str,
        chat_id: str,
        name: str,
        icon_color: int | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Dry-run-gated creation of a forum topic in a Telegram supergroup."""
        pol = self._policy()
        pol.assert_mutation_allowed(
            "create_forum_topic",
            chat_type="forum",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            chat_id=str(chat_id),
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "preview": {"chat_id": str(chat_id), "topic_name": name, "icon_color": icon_color},
                "instruction": "Confirm supergroup chat_id and topic name, then re-call with dry_run=False, confirm=True.",
            }
        creds = load_telegram_credentials(account_id, self.config_dir)
        payload: dict[str, Any] = {"chat_id": str(chat_id), "name": name}
        if icon_color is not None:
            payload["icon_color"] = int(icon_color)
        res = self._call(str(creds["bot_token"]), "createForumTopic", payload=payload)
        if isinstance(res, dict) and res.get("message_thread_id"):
            tg_chat = self.vault.upsert_chat(chat_type="forum", account_id=account_id, external_chat_id=str(chat_id), is_forum=True)
            self.vault.upsert_topic(
                chat_id=tg_chat["chat_id"],
                external_thread_id=res["message_thread_id"],
                title=str(res.get("name") or name),
                account_id=account_id,
                icon_color=int(res.get("icon_color") or 0),
            )
        self.vault.record_audit(
            action="create_forum_topic",
            chat_type="forum",
            account_id=account_id,
            dry_run=False,
            status="created",
            summary=f"Created forum topic {name!r} in {chat_id}",
        )
        return {"status": "created", "result": res}
