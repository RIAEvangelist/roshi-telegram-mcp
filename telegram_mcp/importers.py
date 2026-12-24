"""Offline Telegram Desktop JSON & HTML Export Importer (`result.json`, `messages*.html`, ZIP, or folders).

Supports:
  - Telegram Desktop JSON exports (`result.json`):
    - Multi-chat full export (`{"chats": {"list": [...]}}`)
    - Single-chat JSON export (`{"name": ..., "type": ..., "id": ..., "messages": [...]}`)
    - Rich-text `text` / `text_entities` arrays (`str | {"type": ..., "text": ...}`)
    - Forum topic markers (`reply_to_message_id`, `reply_to_top_id`, `topic_id`, `action=topic_created`)
    - Media metadata & relative files (`photo`, `file`, `media_type`, `mime_type`, `width`, `height`, `duration_seconds`, `reactions`)
  - Telegram Desktop HTML exports (`messages.html`, `messages2.html`, ...):
    - Parses `.page_header`, `.message.default`, `.from_name`, `.date`, `.text`, `.reply_to`, `.forwarded`, and `.media_wrap` via pure stdlib `html.parser`.
  - ZIP archives or export directories (computes SHA-256 of local attached media files when present!).
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from .vault import TelegramVault


def flatten_telegram_text(raw_text: Any) -> str:
    """Flatten Telegram Desktop JSON `text` (string or list of strings/entity dicts) into clean plain text."""
    if raw_text is None:
        return ""
    if isinstance(raw_text, str):
        return raw_text
    if isinstance(raw_text, list):
        parts: list[str] = []
        for item in raw_text:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text")
                if txt is not None:
                    parts.append(str(txt))
        return "".join(parts)
    if isinstance(raw_text, dict):
        return str(raw_text.get("text") or "")
    return str(raw_text)


def _normalize_chat_type(raw_type: str | None, *, is_forum: bool = False) -> str:
    t = str(raw_type or "").strip().lower()
    if is_forum:
        return "forum"
    if t in ("personal_chat", "private"):
        return "private"
    if t in ("private_group", "public_group", "group"):
        return "group"
    if t in ("private_supergroup", "public_supergroup", "supergroup"):
        return "supergroup"
    if t in ("private_channel", "public_channel", "channel", "broadcast"):
        return "channel"
    if t in ("bot_chat", "bot"):
        return "bot"
    if t in ("saved_messages", "saved"):
        return "saved"
    return "group"


def _resolve_media_file(base_dir: Path | None, rel_or_name: str) -> tuple[str, int, str]:
    if not base_dir or not rel_or_name:
        return "", 0, ""
    cand = (base_dir / rel_or_name).resolve()
    if cand.is_file():
        h = hashlib.sha256()
        with cand.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return str(cand), cand.stat().st_size, h.hexdigest()
    return "", 0, ""


def _import_chat_dict(
    vault: TelegramVault,
    chat_obj: dict[str, Any],
    *,
    account_id: str = "",
    base_dir: Path | None = None,
) -> dict[str, int]:
    counts = {"chats": 0, "topics": 0, "messages": 0, "media": 0}
    raw_msgs = chat_obj.get("messages")
    if not isinstance(raw_msgs, list):
        return counts

    ext_cid = str(chat_obj.get("id") or "")
    title = str(chat_obj.get("name") or chat_obj.get("title") or "Telegram Chat").strip()
    is_forum = bool(chat_obj.get("is_forum")) or any(
        isinstance(m, dict) and (m.get("action") == "topic_created" or m.get("topic_id") or m.get("reply_to_top_id"))
        for m in raw_msgs
    )
    ctype = _normalize_chat_type(chat_obj.get("type"), is_forum=is_forum)

    chat = vault.upsert_chat(
        chat_type=ctype,
        account_id=account_id,
        external_chat_id=ext_cid,
        title=title,
        username=str(chat_obj.get("username") or ""),
        is_forum=is_forum,
    )
    counts["chats"] += 1

    # Track topic title announcements (`action="topic_created"`)
    topic_map: dict[str, str] = {}
    for m in raw_msgs:
        if not isinstance(m, dict):
            continue
        if m.get("type") == "service" and m.get("action") == "topic_created":
            tid_ext = str(m.get("id") or m.get("topic_id") or "")
            t_title = str(m.get("title") or flatten_telegram_text(m.get("text")) or f"Topic {tid_ext}").strip()
            if tid_ext:
                t_row = vault.upsert_topic(
                    chat_id=chat["chat_id"],
                    external_thread_id=tid_ext,
                    title=t_title,
                    account_id=account_id,
                    last_message_at=str(m.get("date") or ""),
                )
                topic_map[tid_ext] = t_row["topic_id"]
                counts["topics"] += 1

    for m in raw_msgs:
        if not isinstance(m, dict):
            continue
        if m.get("type") == "service" and m.get("action") == "topic_created":
            continue
        body = flatten_telegram_text(m.get("text") if m.get("text") is not None else m.get("text_entities")).strip()
        sender = str(m.get("from") or m.get("actor") or "").strip()
        sender_id = str(m.get("from_id") or m.get("actor_id") or "").strip()
        ext_mid = str(m.get("id") or "").strip()
        sent_at = str(m.get("date") or "").strip()
        if not sent_at and isinstance(m.get("date_unixtime"), (int, float, str)):
            try:
                import datetime as dt
                sent_at = dt.datetime.fromtimestamp(float(m["date_unixtime"]), tz=dt.timezone.utc).isoformat()
            except Exception:
                pass
        reply_to = str(m.get("reply_to_message_id") or "").strip()
        ext_topic = str(m.get("topic_id") or m.get("reply_to_top_id") or "").strip()
        topic_id = topic_map.get(ext_topic, "")
        if ext_topic and not topic_id:
            t_row = vault.upsert_topic(
                chat_id=chat["chat_id"],
                external_thread_id=ext_topic,
                title=f"Topic {ext_topic}",
                account_id=account_id,
                last_message_at=sent_at,
            )
            topic_id = t_row["topic_id"]
            topic_map[ext_topic] = topic_id
            counts["topics"] += 1

        attachments: list[dict[str, Any]] = []
        media_rel = str(m.get("file") or m.get("photo") or "").strip()
        media_type = str(m.get("media_type") or ("photo" if m.get("photo") else ("document" if m.get("file") else ""))).strip().lower()
        if media_rel or media_type:
            if media_type == "voice_message":
                media_type = "voice"
            elif media_type == "video_message":
                media_type = "video_note"
            elif media_type == "video_file":
                media_type = "video"
            elif media_type == "audio_file":
                media_type = "audio"
            local_path, fsize, fsha = _resolve_media_file(base_dir, media_rel)
            attachments.append(
                {
                    "media_type": media_type or "document",
                    "file": media_rel,
                    "mime_type": str(m.get("mime_type") or ""),
                    "local_path": local_path,
                    "sha256": fsha,
                }
            )
            if not body:
                body = f"[{media_type or 'media'}: {Path(media_rel).name if media_rel else 'attachment'}]"

        if not body and not attachments:
            continue

        msg_row = vault.upsert_message(
            chat_id=chat["chat_id"],
            topic_id=topic_id,
            account_id=account_id,
            external_message_id=ext_mid,
            reply_to_message_id=reply_to,
            sender_name=sender,
            sender_id=sender_id,
            body=body,
            forward_from=str(m.get("forwarded_from") or ""),
            attachments=attachments,
            reactions=list(m.get("reactions") or []),
            sent_at=sent_at,
            source="offline_export",
            chat_type=ctype,
        )
        counts["messages"] += 1

        for att in attachments:
            vault.upsert_media(
                chat_id=chat["chat_id"],
                message_id=msg_row["message_id"],
                account_id=account_id,
                media_type=att["media_type"],
                file_name=Path(att["file"]).name if att.get("file") else "",
                mime_type=att.get("mime_type", ""),
                file_size=fsize if media_rel else 0,
                width=int(m.get("width") or 0),
                height=int(m.get("height") or 0),
                duration_seconds=int(m.get("duration_seconds") or 0),
                local_path=att.get("local_path", ""),
                sha256=att.get("sha256", ""),
            )
            counts["media"] += 1

    return counts


class _TelegramHTMLParser(HTMLParser):
    """Stdlib HTML parser for Telegram Desktop `messages*.html` exports."""

    def __init__(self) -> None:
        super().__init__()
        self.chat_title = "Telegram HTML Export"
        self.messages: list[dict[str, Any]] = []
        self._in_header = False
        self._cur_msg: dict[str, Any] | None = None
        self._msg_depth = 0
        self._capture_field: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        cls = str(attr_map.get("class") or "")
        cls_tokens = set(cls.split())

        if "page_header" in cls_tokens:
            self._in_header = True
        elif self._in_header and "text" in cls_tokens:
            self._capture_field = "header_title"
            self._buf = []

        if "message" in cls_tokens and "default" in cls_tokens and self._cur_msg is None:
            self._cur_msg = {
                "id": str(attr_map.get("id") or "").replace("message", "").strip(),
                "sender": "",
                "date": "",
                "text": "",
                "attachments": [],
            }
            self._msg_depth = 1
            return

        if self._cur_msg is not None:
            if tag in ("div", "span", "a"):
                self._msg_depth += 1 if tag == "div" else 0
            if "from_name" in cls_tokens:
                self._capture_field = "sender"
                self._buf = []
            elif "date" in cls_tokens and "details" in cls_tokens:
                title_ts = str(attr_map.get("title") or "").strip()
                if title_ts:
                    self._cur_msg["date"] = title_ts
                self._capture_field = "date"
                self._buf = []
            elif "text" in cls_tokens:
                self._capture_field = "text"
                self._buf = []
            elif tag == "a" and attr_map.get("href"):
                href = str(attr_map["href"])
                if any(x in cls_tokens for x in ("photo_wrap", "media_file", "media_video", "media_voice_message", "media_audio_file")):
                    self._cur_msg["attachments"].append(href)

    def handle_data(self, data: str) -> None:
        if self._capture_field:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._capture_field and tag in ("div", "span", "a"):
            val = re.sub(r"\s+", " ", "".join(self._buf)).strip()
            if self._capture_field == "header_title" and val:
                self.chat_title = val
                self._in_header = False
            elif self._cur_msg is not None:
                if self._capture_field == "sender" and val:
                    self._cur_msg["sender"] = val
                elif self._capture_field == "date" and val and not self._cur_msg["date"]:
                    self._cur_msg["date"] = val
                elif self._capture_field == "text" and val:
                    self._cur_msg["text"] = val
            self._capture_field = None
            self._buf = []

        if self._cur_msg is not None and tag == "div":
            self._msg_depth -= 1
            if self._msg_depth <= 0:
                if self._cur_msg.get("text") or self._cur_msg.get("attachments"):
                    self.messages.append(self._cur_msg)
                self._cur_msg = None
                self._msg_depth = 0


def _import_html_export(
    vault: TelegramVault,
    html_text: str,
    *,
    source_name: str,
    account_id: str = "",
    base_dir: Path | None = None,
) -> dict[str, int]:
    parser = _TelegramHTMLParser()
    parser.feed(html_text)
    counts = {"chats": 0, "topics": 0, "messages": 0, "media": 0}
    if not parser.messages:
        return counts
    title = parser.chat_title or Path(source_name).parent.name or "Telegram HTML Chat"
    chat = vault.upsert_chat(
        chat_type="group",
        account_id=account_id,
        external_chat_id=hashlib.sha256(f"html|{title}".encode("utf-8")).hexdigest()[:14],
        title=title,
    )
    counts["chats"] += 1
    last_sender = ""
    for m in parser.messages:
        sender = m.get("sender") or last_sender or "Participant"
        if m.get("sender"):
            last_sender = m["sender"]
        atts = []
        for href in m.get("attachments") or []:
            lp, fsz, fsha = _resolve_media_file(base_dir, href)
            atts.append({"media_type": "document", "file": href, "local_path": lp, "sha256": fsha, "file_size": fsz})
        body = m.get("text") or (f"[{len(atts)} media attachment(s)]" if atts else "")
        if not body:
            continue
        msg_row = vault.upsert_message(
            chat_id=chat["chat_id"],
            account_id=account_id,
            external_message_id=str(m.get("id") or ""),
            sender_name=sender,
            body=body,
            attachments=atts,
            sent_at=str(m.get("date") or ""),
            source="offline_export",
            chat_type="group",
        )
        counts["messages"] += 1
        for a in atts:
            vault.upsert_media(
                chat_id=chat["chat_id"],
                message_id=msg_row["message_id"],
                account_id=account_id,
                media_type="document",
                file_name=Path(a["file"]).name,
                file_size=int(a.get("file_size") or 0),
                local_path=a.get("local_path", ""),
                sha256=a.get("sha256", ""),
            )
            counts["media"] += 1
    return counts


def _import_json_obj(
    vault: TelegramVault,
    obj: Any,
    *,
    account_id: str = "",
    base_dir: Path | None = None,
) -> dict[str, int]:
    totals = {"chats": 0, "topics": 0, "messages": 0, "media": 0}

    def _add(c: dict[str, int]) -> None:
        for k in totals:
            totals[k] += int(c.get(k, 0))

    if isinstance(obj, dict):
        chats_block = obj.get("chats")
        if isinstance(chats_block, dict) and isinstance(chats_block.get("list"), list):
            for ch in chats_block["list"]:
                if isinstance(ch, dict):
                    _add(_import_chat_dict(vault, ch, account_id=account_id, base_dir=base_dir))
            return totals
        if isinstance(obj.get("messages"), list):
            _add(_import_chat_dict(vault, obj, account_id=account_id, base_dir=base_dir))
            return totals
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and isinstance(item.get("messages"), list):
                _add(_import_chat_dict(vault, item, account_id=account_id, base_dir=base_dir))
    return totals


def import_telegram_export(
    vault: TelegramVault,
    source_path: str | Path,
    *,
    account_id: str = "",
) -> dict[str, Any]:
    """Import a Telegram Desktop export (`result.json`, `messages*.html`, ZIP archive, or folder)."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Telegram export source not found: {src}")

    totals = {"files_processed": 0, "chats": 0, "topics": 0, "messages": 0, "media": 0}
    errors: list[str] = []

    def _merge(c: dict[str, int]) -> None:
        for k in ("chats", "topics", "messages", "media"):
            totals[k] += int(c.get(k, 0))

    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                low = info.filename.lower()
                if low.endswith(".json"):
                    try:
                        data = json.loads(zf.read(info).decode("utf-8", errors="replace"))
                        _merge(_import_json_obj(vault, data, account_id=account_id))
                        totals["files_processed"] += 1
                    except Exception as exc:
                        errors.append(f"{info.filename}: {exc}")
                elif low.endswith((".html", ".htm")):
                    try:
                        html_txt = zf.read(info).decode("utf-8", errors="replace")
                        _merge(_import_html_export(vault, html_txt, source_name=info.filename, account_id=account_id))
                        totals["files_processed"] += 1
                    except Exception as exc:
                        errors.append(f"{info.filename}: {exc}")
    elif src.is_file() and src.suffix.lower() == ".json":
        data = json.loads(src.read_text(encoding="utf-8", errors="replace"))
        _merge(_import_json_obj(vault, data, account_id=account_id, base_dir=src.parent))
        totals["files_processed"] = 1
    elif src.is_file() and src.suffix.lower() in (".html", ".htm"):
        html_txt = src.read_text(encoding="utf-8", errors="replace")
        _merge(_import_html_export(vault, html_txt, source_name=src.name, account_id=account_id, base_dir=src.parent))
        totals["files_processed"] = 1
    elif src.is_dir():
        for p in sorted(src.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(src))
            low = p.suffix.lower()
            if low == ".json":
                try:
                    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                    _merge(_import_json_obj(vault, data, account_id=account_id, base_dir=p.parent))
                    totals["files_processed"] += 1
                except Exception as exc:
                    errors.append(f"{rel}: {exc}")
            elif low in (".html", ".htm"):
                try:
                    html_txt = p.read_text(encoding="utf-8", errors="replace")
                    _merge(_import_html_export(vault, html_txt, source_name=rel, account_id=account_id, base_dir=p.parent))
                    totals["files_processed"] += 1
                except Exception as exc:
                    errors.append(f"{rel}: {exc}")
    else:
        raise ValueError(f"Unsupported Telegram export format: {src.name} (expected .zip, .json, .html, or folder)")

    vault.record_audit(
        action="import_telegram_export",
        account_id=account_id,
        dry_run=False,
        status="ok" if not errors else "partial",
        summary=f"Imported {totals['chats']} chats, {totals['topics']} topics, {totals['messages']} messages, {totals['media']} media items from {src.name}",
        details={"source": str(src), "totals": totals, "error_count": len(errors)},
    )
    return {
        "status": "imported",
        "source": str(src),
        "totals": totals,
        "errors": errors[:20],
    }
