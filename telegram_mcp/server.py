"""Roshi's Telegram MCP — FastMCP Server (stdio & Streamable HTTP).

100% local hybrid Telegram integration covering Telegram Web (web.telegram.org via TWiN's Bridge),
Telegram Bot API / optional encrypted User Session, and offline Telegram Desktop JSON/HTML exports
across channels, groups, supergroups, forum topics, DMs, bots, and Saved Messages.
"""

from __future__ import annotations

import json
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_CHAT_TYPES, __version__
from .bot_api import (
    TelegramBotClient,
    store_telegram_bot_credentials,
    store_telegram_user_session,
)
from .config import get_service_root
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_telegram_export
from .live_browser import TelegramBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import ensure_service_started_via_server_manager, get_ecosystem_status
from .vault import TelegramVault

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Telegram MCP — 100% local hybrid Telegram integration (Telegram Web via TWiN's Bridge, "
        "Bot API / optional MTProto user session, and offline Telegram Desktop JSON/HTML exports). "
        "Always preview outbound sends, edits, deletes, pins, reactions, or topic creations with dry_run=True first, "
        "and confirm exact target chat/topic and text with the user before passing dry_run=False, confirm=True. "
        "Never leak bot tokens, API hashes, or session strings."
    ),
)

_VAULT = TelegramVault()
_BOT = TelegramBotClient(vault=_VAULT)
_BROWSER = TelegramBrowserController(vault=_VAULT)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def telegram_doctor() -> str:
    """Inspect Roshi's Telegram MCP health, storage paths, TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_chat_types": list(SUPPORTED_CHAT_TYPES),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "hosting": get_hosting_status(),
            "browser": get_browser_diagnostics(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts(connection_mode: str | None = None) -> str:
    """List connected Telegram accounts across TWiN's Bridge (Telegram Web), Bot API, and optional User Session."""
    return _json({"accounts": _VAULT.list_accounts(connection_mode=connection_mode)})


@mcp.tool()
def connect_telegram_browser(
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> str:
    """Connect to live `web.telegram.org` via TWiN's Bridge MV3 first (zero CDP prompts, checks QR/login state)."""
    return _json(
        _BROWSER.connect_session(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
    )


@mcp.tool()
def store_telegram_bot_credentials_tool(
    account_id: str,
    bot_token: str,
    display_name: str = "",
    handle: str = "",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store a Telegram Bot API token locally (never returned in plaintext)."""
    return _json(
        store_telegram_bot_credentials(
            account_id=account_id,
            bot_token=bot_token,
            display_name=display_name,
            handle=handle,
            vault=_VAULT,
        )
    )


@mcp.tool()
def store_telegram_user_session_tool(
    account_id: str,
    api_id: int,
    api_hash: str,
    session_string: str,
    phone_hint: str = "",
    display_name: str = "",
    handle: str = "",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store optional Telegram MTProto user session credentials locally."""
    return _json(
        store_telegram_user_session(
            account_id=account_id,
            api_id=api_id,
            api_hash=api_hash,
            session_string=session_string,
            phone_hint=phone_hint,
            display_name=display_name,
            handle=handle,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_telegram_account(account_id: str) -> str:
    """Verify stored Telegram Bot API token (`getMe`) or MTProto user session configuration."""
    return _json(_BOT.verify_account(account_id))


@mcp.tool()
def sync_telegram(
    mode: str = "browser",
    account_id: str = "",
    limit: int = 30,
    offset: int | None = None,
) -> str:
    """Sync chats, forum topics, messages, and media metadata into the SHA-256 FTS5 vault via 'browser' (TWiN's Bridge) or 'bot_api'."""
    if mode.strip().lower() == "bot_api":
        if not account_id:
            raise ValueError("account_id is required when mode='bot_api'.")
        return _json(_BOT.sync_updates(account_id, limit=limit, offset=offset))
    return _json(_BROWSER.sync_browser(limit=limit))


@mcp.tool()
def list_chats(
    chat_type: str | None = None,
    account_id: str | None = None,
    query: str | None = None,
    limit: int = 50,
) -> str:
    """List vaulted Telegram chats (private, group, supergroup, forum, channel, bot, saved)."""
    return _json({"chats": _VAULT.list_chats(chat_type=chat_type, account_id=account_id, query=query, limit=limit)})


@mcp.tool()
def list_topics(chat_id: str | None = None, limit: int = 100) -> str:
    """List forum topics inside Telegram forum supergroups."""
    return _json({"topics": _VAULT.list_topics(chat_id=chat_id, limit=limit)})


@mcp.tool()
def get_chat_messages(chat_id: str, topic_id: str | None = None, limit: int = 100) -> str:
    """Read vaulted messages inside a Telegram chat or specific forum topic (policy & redaction enforced)."""
    return _json({"chat_id": chat_id, "topic_id": topic_id, "messages": _VAULT.get_messages(chat_id, topic_id=topic_id, limit=limit)})


@mcp.tool()
def list_media(chat_id: str | None = None, media_type: str | None = None, limit: int = 100) -> str:
    """List vaulted Telegram media metadata & local SHA-256 file references (photo, video, document, voice, audio, sticker, animation)."""
    return _json({"media": _VAULT.list_media(chat_id=chat_id, media_type=media_type, limit=limit)})


@mcp.tool()
def search_telegram_vault(
    query: str,
    chat_type: str | None = None,
    item_type: str | None = None,
    limit: int = 30,
) -> str:
    """Full-text FTS5 search across all locally vaulted Telegram messages, chats, forum topics, and media."""
    return _json(
        {
            "query": query,
            "results": _VAULT.search(query, chat_type=chat_type, item_type=item_type, limit=limit),
        }
    )


@mcp.tool()
def send_telegram_message(
    chat_id: str,
    body: str,
    mode: str = "auto",
    account_id: str = "",
    topic_id: str = "",
    reply_to_message_id: str = "",
    parse_mode: str = "",
    media_path: str = "",
    media_type: str = "document",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send a Telegram message/media to a chat, channel, or forum topic (Bot API or Telegram Web). ALWAYS defaults to dry_run=True; requires dry_run=False and confirm=True."""
    eff_mode = (mode or "auto").strip().lower()
    use_bot = eff_mode == "bot_api"
    if eff_mode == "auto":
        if account_id:
            acct = _VAULT.get_account(account_id)
            use_bot = bool(acct and acct.get("connection_mode") == "bot_api")
    if use_bot:
        return _json(
            _BOT.send_message(
                account_id=account_id,
                chat_id=chat_id,
                body=body,
                topic_id=topic_id or None,
                reply_to_message_id=reply_to_message_id or None,
                parse_mode=parse_mode,
                media_path=media_path,
                media_type=media_type,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.send_browser_message(
            chat_title_or_url=chat_id,
            body=body,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_telegram_message(
    action: str,
    account_id: str,
    chat_id: str,
    message_id: int | str,
    new_text: str = "",
    emoji: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Edit, delete, pin, or react to a Telegram message via Bot API (`action='edit'|'delete'|'pin'|'react'`). ALWAYS defaults to dry_run=True."""
    return _json(
        _BOT.manage_message(
            action=action,
            account_id=account_id,
            chat_id=chat_id,
            message_id=message_id,
            new_text=new_text,
            emoji=emoji,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def create_forum_topic(
    account_id: str,
    chat_id: str,
    name: str,
    icon_color: int | None = None,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Create a forum topic in a Telegram supergroup via Bot API. ALWAYS defaults to dry_run=True."""
    return _json(
        _BOT.create_forum_topic(
            account_id=account_id,
            chat_id=chat_id,
            name=name,
            icon_color=icon_color,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_drafts(
    action: str = "list",
    draft_id: str | None = None,
    chat_id: str = "",
    topic_id: str = "",
    body: str = "",
    target_label: str = "",
) -> str:
    """Manage local staged Telegram drafts (action='list' | 'save' | 'delete')."""
    act = action.strip().lower()
    if act == "save":
        return _json(
            {
                "draft": _VAULT.save_draft(
                    chat_id=chat_id,
                    topic_id=topic_id,
                    body=body,
                    target_label=target_label,
                    draft_id=draft_id,
                )
            }
        )
    if act == "delete":
        if not draft_id:
            raise ValueError("draft_id is required for action='delete'.")
        return _json({"deleted": _VAULT.delete_draft(draft_id), "draft_id": draft_id})
    return _json({"drafts": _VAULT.list_drafts()})


@mcp.tool()
def import_telegram_export_tool(source_path: str, account_id: str = "") -> str:
    """Import an offline Telegram Desktop export (`result.json`, `messages*.html`, ZIP archive, or folder) into the SHA-256 FTS5 vault."""
    return _json(import_telegram_export(_VAULT, source_path, account_id=account_id))


@mcp.tool()
def export_telegram_archive(
    chat_type: str | None = None,
    chat_id: str | None = None,
    label: str = "telegram-archive",
) -> str:
    """Export a SHA-256 verified archive bundle (JSON, CSV, Markdown + manifest.json) to `<TWiN/Roshi-MCP>/telegram/exports/`."""
    return _json(_VAULT.export_archive_bundle(chat_type=chat_type, chat_id=chat_id, label=label))


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str = "",
    chat_type: str = "all",
    chat_filter: str = "",
    keyword: str = "",
    sender_filter: str = "",
    enabled: bool = True,
) -> str:
    """Manage local watch rules for Telegram messages/channels/topics (action='list' | 'add' | 'toggle' | 'delete')."""
    act = action.strip().lower()
    if act == "add":
        return _json(
            {
                "rule": _VAULT.add_watch_rule(
                    name=name or f"Watch {keyword or sender_filter or chat_filter}",
                    chat_type=chat_type,
                    chat_filter=chat_filter,
                    keyword=keyword,
                    sender_filter=sender_filter,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete" and rule_id:
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    return _json({"rules": _VAULT.list_watch_rules()})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    allowed_chat_types: list[str] | None = None,
    add_ignored_chat: str = "",
    add_ignored_user: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Telegram privacy & safety policy (cannot weaken a CLI-locked policy)."""
    pol = load_policy()
    if action.strip().lower() == "update":
        if read_only_mode is not None:
            pol.read_only_mode = bool(read_only_mode)
        if allowed_chat_types is not None:
            pol.allowed_chat_types = [str(c) for c in allowed_chat_types]
        if add_ignored_chat and add_ignored_chat not in pol.ignored_chats:
            pol.ignored_chats.append(add_ignored_chat)
        if add_ignored_user and add_ignored_user not in pol.ignored_users:
            pol.ignored_users.append(add_ignored_user)
        if add_ignored_keyword and add_ignored_keyword not in pol.ignored_keywords:
            pol.ignored_keywords.append(add_ignored_keyword)
        pol = save_policy(pol, from_cli=False)
    return _json(pol.to_dict())


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting for Roshi's Telegram Studio (action='status'|'enable_intranet'|'disable_intranet'|'rotate_token'|'start')."""
    act = action.strip().lower()
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    return _json(get_hosting_status(port=port))


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Start Roshi's Telegram Studio daemon (via Server Manager when online) and open `https://roshi.telegram.local/` in a chromeless desktop app window."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    mcp.run()


if __name__ == "__main__":
    main()
