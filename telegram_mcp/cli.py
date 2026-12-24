"""Standalone CLI for Roshi's Telegram MCP (`roshi-telegram-cli`).

Supports Hermes, OpenClaw, scripts, headless automations, hosting control, and CLI-locked
privacy policy management (`policy lock` / `policy unlock`).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_CHAT_TYPES, __version__
from .bot_api import TelegramBotClient
from .dashboard import serve_dashboard
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_telegram_export
from .live_browser import TelegramBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import TelegramVault


def _out(data: Any) -> int:
    print(json.dumps(data, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="roshi-telegram-cli", description=f"{SERVICE_NAME} v{__version__} CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Show system, vault, browser, and Roshi ecosystem diagnostics")
    sub.add_parser("accounts", help="List connected Telegram accounts")

    p_chats = sub.add_parser("chats", help="List vaulted Telegram chats")
    p_chats.add_argument("--type", dest="chat_type", choices=list(SUPPORTED_CHAT_TYPES), default=None)
    p_chats.add_argument("--limit", type=int, default=50)

    p_topics = sub.add_parser("topics", help="List vaulted forum topics")
    p_topics.add_argument("--chat-id", default=None)
    p_topics.add_argument("--limit", type=int, default=100)

    p_search = sub.add_parser("search", help="Full-text FTS5 search across the local Telegram vault")
    p_search.add_argument("query", help="Search query")
    p_search.add_argument("--type", dest="chat_type", choices=list(SUPPORTED_CHAT_TYPES), default=None)
    p_search.add_argument("--item-type", default=None)
    p_search.add_argument("--limit", type=int, default=30)

    p_sync = sub.add_parser("sync", help="Sync Telegram updates into the local vault")
    p_sync.add_argument("--mode", choices=["browser", "bot_api"], default="browser")
    p_sync.add_argument("--account-id", default="")
    p_sync.add_argument("--limit", type=int, default=30)

    p_send = sub.add_parser("send", help="Dry-run-gated Telegram message send (Bot API or Telegram Web)")
    p_send.add_argument("chat_id", help="Target chat ID, @username, or web chat title")
    p_send.add_argument("--body", default="", help="Message text")
    p_send.add_argument("--body-file", default="", help="Read message text from UTF-8 file")
    p_send.add_argument("--mode", choices=["browser", "bot_api"], default="browser")
    p_send.add_argument("--account-id", default="")
    p_send.add_argument("--topic-id", default="")
    p_send.add_argument("--media", default="")
    p_send.add_argument("--confirm", action="store_true", help="Execute live send (omit for dry-run preview)")

    p_imp = sub.add_parser("import", help="Import an offline Telegram Desktop export (result.json, HTML, ZIP, folder)")
    p_imp.add_argument("source_path")
    p_imp.add_argument("--account-id", default="")

    p_exp = sub.add_parser("export", help="Export a SHA-256 verified archive bundle")
    p_exp.add_argument("--type", dest="chat_type", choices=list(SUPPORTED_CHAT_TYPES), default=None)
    p_exp.add_argument("--label", default="telegram-archive")

    p_pol = sub.add_parser("policy", help="Inspect or lock/unlock the local Telegram privacy policy")
    p_pol.add_argument("action", choices=["show", "lock", "unlock", "read-only-on", "read-only-off"])

    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet hosting and Studio dashboard")
    p_host.add_argument(
        "action",
        choices=["status", "start", "enable-intranet", "disable-intranet", "rotate-token", "open-dashboard", "register"],
    )
    p_host.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    return p


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    args = build_parser().parse_args(argv)
    vault = TelegramVault()

    if args.cmd == "doctor":
        return _out(
            {
                "service_id": SERVICE_ID,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "vault": vault.get_stats(),
                "hosting": get_hosting_status(),
                "browser": get_browser_diagnostics(),
                "ecosystem": get_ecosystem_status(),
                "policy": load_policy().to_dict(),
            }
        )

    if args.cmd == "accounts":
        return _out({"accounts": vault.list_accounts()})

    if args.cmd == "chats":
        return _out({"chats": vault.list_chats(chat_type=args.chat_type, limit=args.limit)})

    if args.cmd == "topics":
        return _out({"topics": vault.list_topics(chat_id=args.chat_id, limit=args.limit)})

    if args.cmd == "search":
        return _out({"results": vault.search(args.query, chat_type=args.chat_type, item_type=args.item_type, limit=args.limit)})

    if args.cmd == "sync":
        if args.mode == "bot_api":
            return _out(TelegramBotClient(vault=vault).sync_updates(args.account_id, limit=args.limit))
        return _out(TelegramBrowserController(vault=vault).sync_browser(limit=args.limit))

    if args.cmd == "send":
        body_text = args.body
        if args.body_file:
            body_text = Path(args.body_file).read_text(encoding="utf-8")
        if args.mode == "bot_api":
            return _out(
                TelegramBotClient(vault=vault).send_message(
                    account_id=args.account_id,
                    chat_id=args.chat_id,
                    body=body_text,
                    topic_id=args.topic_id or None,
                    media_path=args.media,
                    dry_run=not bool(args.confirm),
                    confirm=bool(args.confirm),
                )
            )
        return _out(
            TelegramBrowserController(vault=vault).send_browser_message(
                chat_title_or_url=args.chat_id,
                body=body_text,
                dry_run=not bool(args.confirm),
                confirm=bool(args.confirm),
            )
        )

    if args.cmd == "import":
        return _out(import_telegram_export(vault, args.source_path, account_id=args.account_id))

    if args.cmd == "export":
        return _out(vault.export_archive_bundle(chat_type=args.chat_type, label=args.label))

    if args.cmd == "policy":
        pol = load_policy()
        if args.action == "lock":
            pol.locked = True
            pol = save_policy(pol, from_cli=True)
        elif args.action == "unlock":
            pol.locked = False
            pol = save_policy(pol, from_cli=True)
        elif args.action == "read-only-on":
            pol.read_only_mode = True
            pol = save_policy(pol, from_cli=True)
        elif args.action == "read-only-off":
            pol.read_only_mode = False
            pol = save_policy(pol, from_cli=True)
        return _out(pol.to_dict())

    if args.cmd == "hosting":
        if args.action == "status":
            return _out(get_hosting_status(port=args.port))
        if args.action == "enable-intranet":
            return _out(enable_intranet(port=args.port))
        if args.action == "disable-intranet":
            return _out(disable_intranet(port=args.port))
        if args.action == "rotate-token":
            return _out(rotate_token(port=args.port))
        if args.action == "register":
            return _out(register_with_server_manager(port=args.port))
        if args.action == "open-dashboard":
            return _out(open_dashboard_window(port=args.port))
        if args.action == "start":
            serve_dashboard(port=args.port, blocking=True)
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
