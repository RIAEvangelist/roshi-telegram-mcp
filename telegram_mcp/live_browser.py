"""Live Telegram Web (`https://web.telegram.org/`) Controller — TWiN's Bridge MV3 first.

Follows Roshi's `roshi-google-web-signin.md` & `mcp-auth-attention.md` standards:
  1. Always tries **TWiN's Bridge MV3 extension** (`ensure_twin_bridge_session(..., raise_if_installed=True)`)
     first so there are ZERO "Allow remote debugging?" prompts and ZERO browser freezes.
  2. Never collects phone numbers, login codes, or 2FA passwords — reports honest `needs_user_login`
     when Telegram Web displays QR / phone sign-in.
  3. Extracts visible chats (channels, groups, forum topics, DMs), unread badges, recent messages,
     and media metadata into `TelegramVault`.
  4. All outbound browser sends default strictly to `dry_run=True` preview (`confirm=True` required).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import SERVICE_ID, SERVICE_NAME
from .browser_profiles import discover_browser_profiles, find_browser_executable, resolve_profile_for_account
from .config import TELEGRAM_WEB_URL, ensure_private_dir, get_default_config_dir, get_shared_dir
from .policy import TelegramPolicy, load_policy
from .roshi_ecosystem import notify_speech
from .twin_bridge_client import (
    TwinBridgeClient,
    TwinBridgeInstalledButUnavailableError,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import TelegramVault

AUTH_PREFS_FILENAME = "auth_preferences.json"
_WEB_MATCH_PREFIXES = ["https://web.telegram.org/"]


def get_preferred_browser(config_dir: Path | None = None) -> dict[str, Any]:
    for base in (Path(config_dir or get_default_config_dir()), get_shared_dir()):
        p = base / AUTH_PREFS_FILENAME
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
    return {"preferred_browser": "chrome", "profile_directory": ""}


def set_preferred_browser(
    browser_id: str,
    *,
    profile_directory: str = "",
    config_dir: Path | None = None,
) -> dict[str, Any]:
    data = get_preferred_browser(config_dir)
    data["preferred_browser"] = str(browser_id or "chrome").strip().lower()
    if profile_directory:
        data["profile_directory"] = profile_directory
    path = ensure_private_dir(Path(config_dir or get_default_config_dir())) / AUTH_PREFS_FILENAME
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def get_browser_diagnostics(
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    prefs = get_preferred_browser(config_dir)
    eff_browser = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    eff_profile = (profile_directory or prefs.get("profile_directory") or "").strip()
    browsers = [
        {"id": bid, "name": label, "installed": bool(find_browser_executable(bid))}
        for bid, label in (("chrome", "Google Chrome"), ("msedge", "Microsoft Edge"), ("brave", "Brave"), ("chromium", "Chromium"))
        if find_browser_executable(bid)
    ] or [{"id": "chrome", "name": "Google Chrome", "installed": False}]
    profiles = discover_browser_profiles(eff_browser)
    bridge = get_twin_bridge_status(
        browser_id=eff_browser,
        profile_directory=eff_profile or None,
        mcp_id=SERVICE_ID,
    )
    return {
        "preferred_browser": eff_browser,
        "preferred_profile": eff_profile,
        "installed_browsers": browsers,
        "profiles": profiles,
        "twin_bridge": {
            "server_manager_online": bool(bridge.get("server_manager_online")),
            "extension_installed": bool(bridge.get("extension_installed")),
            "connected": bool(bridge.get("connected")),
            "active_session_count": int(bridge.get("active_session_count") or 0),
        },
        "cdp_idle_detach_sec": int(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC") or 20),
    }


class TelegramBrowserController:
    """Live Telegram Web (`web.telegram.org`) session controller via TWiN's Bridge MV3."""

    def __init__(
        self,
        *,
        vault: TelegramVault | None = None,
        config_dir: Path | None = None,
        policy: TelegramPolicy | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or TelegramVault(config_dir=config_dir)
        self._policy_override = policy

    def _policy(self) -> TelegramPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _resolve_target(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[str, str]:
        prefs = get_preferred_browser(self.config_dir)
        bid = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
        pdir = (profile_directory or prefs.get("profile_directory") or "").strip()
        if not pdir and account_hint:
            resolved = resolve_profile_for_account(browser_id=bid, account_hint=account_hint, mcp_id=SERVICE_ID)
            if isinstance(resolved, dict) and resolved.get("profile_directory"):
                pdir = str(resolved["profile_directory"])
            elif isinstance(resolved, str) and resolved:
                pdir = resolved
        return bid, pdir

    def _open_bridge_page(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        status_text: str = "Syncing Telegram Web…",
        activate: bool = False,
    ) -> tuple[TwinBridgeClient, Any, dict[str, Any]]:
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        session = ensure_twin_bridge_session(
            TELEGRAM_WEB_URL,
            browser_id=bid,
            profile_directory=pdir or None,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            wait_seconds=18.0,
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError(
                f"TWiN's Bridge is not active for {bid} ({pdir or 'Default'}). "
                "Install/enable TWiN's Bridge or open Chrome signed into web.telegram.org."
            )
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=str(session.get("session_id") or ""),
            browser_id=bid,
            profile_directory=pdir,
            account_hint=account_hint or "",
        )
        _ctx, page, opened = client.open_context_and_page(
            TELEGRAM_WEB_URL,
            match_prefixes=_WEB_MATCH_PREFIXES,
            activate=activate,
            service_name=SERVICE_NAME,
            status_text=status_text,
        )
        session_info = dict(session or {})
        session_info["opened_new"] = bool(opened)
        return client, page, session_info

    def connect_session(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        activate_tab: bool = False,
    ) -> dict[str, Any]:
        """Connect to `web.telegram.org` via TWiN's Bridge MV3 and inspect sign-in readiness."""
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        try:
            _client, page, session = self._open_bridge_page(
                browser_id=bid,
                profile_directory=pdir,
                account_hint=account_hint,
                status_text="Checking Telegram Web Session…",
                activate=activate_tab,
            )
        except TwinBridgeInstalledButUnavailableError as exc:
            notify_speech(
                f"Roshi, Telegram MCP needs {bid} open with TWiN's Bridge active to connect Telegram Web.",
                priority="high",
            )
            return {
                "status": "needs_bridge_attention",
                "browser": bid,
                "profile_directory": pdir,
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "status": "browser_unavailable",
                "browser": bid,
                "profile_directory": pdir,
                "error": str(exc),
                "web_url": TELEGRAM_WEB_URL,
            }

        cur_url = page.url
        needs_login = False
        try:
            try:
                needs_login = bool(
                    page.evaluate(
                        """() => {
                            const txt = (document.body.innerText || '').toLowerCase();
                            return !!document.querySelector('canvas.qr-canvas, .auth-image, input[name="phone_number"]')
                                || txt.includes('log in to telegram by qr code')
                                || txt.includes('sign in to telegram');
                        }"""
                    )
                )
            except Exception:
                pass

            if needs_login:
                notify_speech(
                    f"Roshi, Telegram Web needs you to scan the QR code or sign in inside {bid}.",
                    priority="high",
                )
                return {
                    "status": "needs_user_login",
                    "browser": bid,
                    "profile_directory": pdir,
                    "current_url": cur_url,
                    "message": f"Please scan the Telegram QR code or complete sign-in inside {bid}, then retry.",
                }

            profile_label = str(session.get("profile_email") or session.get("profile_name") or pdir or "default")
            account = self.vault.upsert_account(
                account_id=f"twin_bridge:{(pdir or 'default').lower().replace(' ', '_')}",
                connection_mode="twin_bridge",
                account_type="user",
                handle=profile_label,
                display_name=f"Telegram Web ({profile_label})",
                profile_directory=pdir,
                browser_id=bid,
                status="connected",
                metadata={"last_url": cur_url},
            )
            return {
                "status": "connected",
                "connection_mode": "twin_bridge",
                "account": account,
                "current_url": cur_url,
            }
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass

    def sync_browser(
        self,
        *,
        limit: int = 30,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        """Extract visible chats, forum topics, and open-thread messages from `web.telegram.org` into TelegramVault."""
        pol = self._policy()
        try:
            _client, page, session = self._open_bridge_page(
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text="Syncing Telegram Web chats…",
                activate=False,
            )
        except Exception as exc:
            return {"status": "sync_unavailable", "error": str(exc)}

        opened_new = bool((session or {}).get("opened_new"))
        try:
            account_id = f"twin_bridge:{str(session.get('profile_directory') or 'default').lower().replace(' ', '_')}"
            self.vault.upsert_account(
                account_id=account_id,
                connection_mode="twin_bridge",
                account_type="user",
                display_name="Telegram Web (Live Browser)",
                profile_directory=str(session.get("profile_directory") or ""),
                browser_id=str(session.get("browser") or "chrome"),
                status="connected",
            )

            extracted = page.evaluate(
                """(lim) => {
                    const chats = [];
                    const rows = document.querySelectorAll('.chatlist-chat, [data-peer-id], .ListItem.Chat');
                    for (const el of rows) {
                        const peerId = el.getAttribute('data-peer-id') || '';
                        const titleEl = el.querySelector('.peer-title, .user-title, .title h3');
                        const msgEl = el.querySelector('.dialog-subtitle, .last-message');
                        const unreadEl = el.querySelector('.unread, .Badge');
                        const title = (titleEl ? titleEl.innerText : (el.innerText || '').split('\\n')[0] || '').trim();
                        const snippet = (msgEl ? msgEl.innerText : '').trim();
                        const unread = parseInt((unreadEl ? unreadEl.innerText : '0').replace(/\\D/g, ''), 10) || 0;
                        if (!title) continue;
                        const isForum = !!el.querySelector('.topic-icon, .forum-icon');
                        const isSaved = /saved messages/i.test(title);
                        chats.push({
                            peerId,
                            title,
                            snippet,
                            unread,
                            chatType: isSaved ? 'saved' : (isForum ? 'forum' : (peerId.startsWith('-') ? 'supergroup' : 'private')),
                            isForum
                        });
                        if (chats.length >= lim) break;
                    }
                    const activeTitleEl = document.querySelector('.chat-info .peer-title, .TopBar .title h3');
                    const activeTitle = activeTitleEl ? activeTitleEl.innerText.trim() : '';
                    const messages = [];
                    const bubbles = document.querySelectorAll('.message, .Message');
                    for (const b of bubbles) {
                        const mid = b.getAttribute('data-mid') || b.getAttribute('data-message-id') || '';
                        const txtEl = b.querySelector('.message-content, .text-content');
                        const senderEl = b.querySelector('.peer-title, .sender-title');
                        const body = (txtEl ? txtEl.innerText : '').trim();
                        const attachments = [];
                        const seenAtt = new Set();
                        const addAtt = (kind, node, explicitUrl) => {
                            if (!node) return;
                            if (node.closest && node.closest('.avatar, .Avatar, .peer-avatar, .sender-avatar, .reactions, .Reactions')) return;
                            const href = (node.getAttribute && node.getAttribute('href')) || '';
                            const src = (node.getAttribute && node.getAttribute('src')) || node.currentSrc || '';
                            const url = String(explicitUrl || href || src || '').trim();
                            const alt = ((node.getAttribute && node.getAttribute('alt')) || '').trim();
                            const title = ((node.getAttribute && node.getAttribute('title')) || '').trim();
                            const ariaLabel = ((node.getAttribute && node.getAttribute('aria-label')) || '').trim();
                            const nameEl = node.querySelector && node.querySelector('.document-name, .file-title, .audio-title');
                            const labelText = ((nameEl && nameEl.innerText) || node.innerText || '').trim().slice(0, 140);
                            const name = title || alt || ariaLabel || labelText || (url ? url.split('/').pop().split('?')[0] : '') || kind;
                            if (!url && !alt && !title && !ariaLabel && !labelText) return;
                            const key = `${kind}|${url}|${name}`;
                            if (seenAtt.has(key)) return;
                            seenAtt.add(key);
                            attachments.push({
                                kind,
                                media_type: kind,
                                name,
                                title,
                                alt,
                                aria_label: ariaLabel,
                                href,
                                src,
                                url
                            });
                        };
                        b.querySelectorAll('.media-photo img, .photo img, .attachment img, img[src]').forEach((n) => addAtt('photo', n, n.getAttribute('src')));
                        b.querySelectorAll('.media-video video, .round-video video, video').forEach((n) => {
                            const s = n.querySelector && n.querySelector('source');
                            addAtt('video', n, (n.getAttribute && n.getAttribute('src')) || (s && s.getAttribute('src')) || '');
                        });
                        b.querySelectorAll('audio, .voice-message, .audio-wrapper, .media-voice, [aria-label*="voice" i], [aria-label*="audio" i]').forEach((n) => {
                            const s = n.querySelector && n.querySelector('source');
                            addAtt('voice', n, (n.getAttribute && n.getAttribute('src')) || (s && s.getAttribute('src')) || '');
                        });
                        b.querySelectorAll('.document, .document-wrapper, .File, a[download], [data-doc-id]').forEach((n) => {
                            const a = n.tagName === 'A' ? n : (n.querySelector && n.querySelector('a[href]'));
                            addAtt('document', n, (a && a.getAttribute('href')) || '');
                        });
                        b.querySelectorAll('.media-sticker, .Sticker').forEach((n) => {
                            const img = n.querySelector && n.querySelector('img[src]');
                            addAtt('sticker', n, (img && img.getAttribute('src')) || '');
                        });
                        if (!body && attachments.length === 0) continue;
                        messages.push({
                            mid,
                            sender: (senderEl ? senderEl.innerText : '').trim(),
                            body: body.slice(0, 2000),
                            attachments
                        });
                    }
                    return { url: location.href, activeTitle, chats, messages: messages.slice(-lim) };
                }""",
                int(limit),
            ) or {}

            synced = {"chats": 0, "messages": 0, "media": 0}
            for ch in extracted.get("chats") or []:
                ctype = str(ch.get("chatType") or "private")
                if not pol.is_chat_type_allowed(ctype):
                    continue
                self.vault.upsert_chat(
                    chat_type=ctype,
                    account_id=account_id,
                    external_chat_id=str(ch.get("peerId") or ""),
                    title=str(ch.get("title") or "Chat")[:160],
                    is_forum=bool(ch.get("isForum")),
                    unread_count=int(ch.get("unread") or 0),
                    last_snippet=str(ch.get("snippet") or "")[:240],
                )
                synced["chats"] += 1

            active_title = str(extracted.get("activeTitle") or "").strip()
            if active_title and (extracted.get("messages") or []):
                active_chat = self.vault.upsert_chat(
                    chat_type="group",
                    account_id=account_id,
                    title=active_title,
                )
                for m in extracted.get("messages") or []:
                    body = str(m.get("body") or "").strip()
                    attachments = [
                        a
                        for a in (m.get("attachments") or [])
                        if isinstance(a, dict)
                        and any(
                            str(a.get(k) or "").strip()
                            for k in ("url", "href", "src", "name", "title", "alt", "aria_label")
                        )
                    ]
                    if not body and not attachments:
                        continue
                    msg_row = self.vault.upsert_message(
                        chat_id=active_chat["chat_id"],
                        account_id=account_id,
                        external_message_id=str(m.get("mid") or ""),
                        sender_name=str(m.get("sender") or active_title),
                        body=body,
                        attachments=attachments,
                        source="live_browser",
                    )
                    for idx, att in enumerate(attachments):
                        att_name = str(
                            att.get("name")
                            or att.get("title")
                            or att.get("alt")
                            or att.get("aria_label")
                            or f"attachment_{idx}"
                        ).strip()
                        mtype = str(att.get("media_type") or att.get("kind") or "document").strip().lower()
                        self.vault.upsert_media(
                            chat_id=active_chat["chat_id"],
                            message_id=msg_row["message_id"],
                            account_id=account_id,
                            media_type=mtype,
                            file_id=str(att.get("url") or att.get("href") or att.get("src") or f"{msg_row['message_id']}_{idx}"),
                            file_name=att_name,
                            metadata=att,
                        )
                        synced["media"] += 1
                    synced["messages"] += 1

            self.vault.mark_account_synced(account_id)
            self.vault.record_audit(
                action="sync_telegram_browser",
                account_id=account_id,
                dry_run=False,
                status="ok",
                summary=f"Synced {synced['chats']} chats, {synced['messages']} active messages, and {synced['media']} media items from web.telegram.org",
                details=synced,
            )
            return {"status": "synced", "connection_mode": "twin_bridge", "account_id": account_id, "synced": synced}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new and hasattr(page, "close"):
                try:
                    page.close()
                except Exception:
                    pass

    def send_browser_message(
        self,
        *,
        chat_title_or_url: str,
        body: str,
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        activate_tab: bool = False,
    ) -> dict[str, Any]:
        """Dry-run-gated live Telegram Web message sender via TWiN's Bridge."""
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_telegram_browser_message",
            dry_run=dry_run,
            confirm=confirm,
            chat_id=chat_title_or_url,
            chat_title=chat_title_or_url,
        )
        if dry_run:
            draft = self.vault.save_draft(
                chat_id=chat_title_or_url,
                target_label=chat_title_or_url,
                body=body,
                status="previewed",
            )
            self.vault.record_audit(
                action="send_telegram_browser_message",
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview staged for Telegram Web -> {chat_title_or_url}",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {"mode": "browser", "target": chat_title_or_url, "body": body},
                "instruction": "Confirm exact target chat and message text, then re-call with dry_run=False, confirm=True.",
            }

        try:
            _client, page, session = self._open_bridge_page(
                browser_id=browser_id,
                profile_directory=profile_directory,
                status_text="Sending message on Telegram Web…",
                activate=bool(activate_tab),
            )
        except TwinBridgeInstalledButUnavailableError as exc:
            return {"status": "needs_bridge_attention", "error": str(exc)}
        except Exception as exc:
            return {"status": "browser_unavailable", "error": str(exc)}

        opened_new = bool((session or {}).get("opened_new"))
        try:
            if chat_title_or_url.startswith("http"):
                page.goto(chat_title_or_url)

            composer_selectors = (
                '.input-message-input[contenteditable="true"]',
                '#editable-message-text',
                'div[role="textbox"][contenteditable="true"]',
            )
            sent = False
            for sel in composer_selectors:
                loc = page.locator(sel).last
                if loc.count() > 0:
                    loc.click()
                    loc.fill(body)
                    page.keyboard.press("Enter")
                    sent = True
                    break
            if not sent:
                return {
                    "status": "composer_not_found",
                    "message": "Opened web.telegram.org, but no active message composer was found. Select the target chat first.",
                }

            self.vault.record_audit(
                action="send_telegram_browser_message",
                dry_run=False,
                status="sent",
                summary=f"Sent Telegram Web message to {chat_title_or_url}",
            )
            return {"status": "sent", "mode": "twin_bridge", "target": chat_title_or_url}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new and hasattr(page, "close"):
                try:
                    page.close()
                except Exception:
                    pass
