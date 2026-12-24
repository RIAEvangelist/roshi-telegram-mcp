---
name: roshi-telegram-mcp
description: >-
  100% local hybrid Telegram MCP covering Telegram Web (web.telegram.org via TWiN's Bridge),
  Telegram Bot API & optional DPAPI-encrypted MTProto User Session, and offline Telegram Desktop
  JSON/HTML export importer — spanning channels, groups, supergroups, forum topics, DMs, bots,
  Saved Messages, media metadata/files, watch rules, SHA-256 FTS5 vault, and dry-run-safe Studio
  dashboard (`https://roshi.telegram.local/`). Use when connecting, syncing, searching, archiving,
  monitoring, or safely messaging across Telegram.
---

# Roshi's Telegram MCP

Roshi's Telegram MCP connects **Antigravity, Hermes, OpenClaw, Claude Code, Codex, VS Code / Copilot, and local CLI scripts** to Telegram while keeping 100% of your tokens, sessions, media metadata, and SHA-256 archives strictly on hardware you control.

## Core Workflows
1. **Health & Diagnostics**: Call `telegram_doctor()` to inspect TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status.
2. **Connect Telegram Web via TWiN's Bridge First**: Call `connect_telegram_browser()` to attach cleanly to `https://web.telegram.org/` with zero CDP prompts.
3. **Bot API / Optional User Session**: Call `store_telegram_bot_credentials_tool(...)` or `store_telegram_user_session_tool(...)` (DPAPI/PBKDF2 encrypted locally) and verify with `verify_telegram_account(account_id=...)`.
4. **Sync & Offline Desktop Exports**: Call `sync_telegram(...)` for live updates or `import_telegram_export_tool(source_path=...)` to ingest Telegram Desktop `result.json`, `messages*.html`, ZIP archives, or export folders (including forum topics and media SHA-256 digests).
5. **Browse, Search & Export**: Call `list_chats(...)`, `list_topics(...)`, `get_chat_messages(...)`, `list_media(...)`, `search_telegram_vault(query=...)`, or `export_telegram_archive(...)`.
6. **Dry-Run-Gated Messaging & Topics**: Always call `send_telegram_message`, `manage_telegram_message`, or `create_forum_topic` with `dry_run=True` first to stage a preview, confirm exact target chat/topic and text with the user, and only then pass `dry_run=False, confirm=True`.
7. **Studio Dashboard**: Call `open_dashboard()` to open `https://roshi.telegram.local/` in a chromeless desktop app window (resizable/collapsible rails, Theater & Fullscreen modes, and opt-in Intranet QR sharing via `manage_hosting`).
