"""Comprehensive test suite for Roshi's Telegram MCP (100% synthetic fixtures, zero PII)."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import httpx
import pytest

from telegram_mcp import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID
from telegram_mcp.bot_api import (
    TelegramBotClient,
    _scrub_tokens,
    load_telegram_credentials,
    store_telegram_bot_credentials,
    store_telegram_user_session,
)
from telegram_mcp.cli import main as cli_main
from telegram_mcp.config import get_service_root
from telegram_mcp.crypto import read_encrypted_json, write_encrypted_json
from telegram_mcp.dashboard import serve_dashboard
from telegram_mcp.desktop_app import SERVICE_WORKER_JS, build_web_manifest, open_dashboard_window
from telegram_mcp.hosting import (
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    rotate_token,
)
from telegram_mcp.importers import flatten_telegram_text, import_telegram_export
from telegram_mcp.live_browser import TelegramBrowserController
from telegram_mcp.policy import PolicyLockedError, PolicyViolationError, TelegramPolicy, load_policy, save_policy
from telegram_mcp.process_identity import apply_current_process_identity, ensure_branded_launcher
from telegram_mcp.roshi_ecosystem import register_with_server_manager
from telegram_mcp.server import mcp as telegram_mcp_server
from telegram_mcp.vault import TelegramVault


def test_mcp_server_and_constants() -> None:
    assert telegram_mcp_server is not None
    assert SERVICE_ID == "roshi-telegram-mcp"
    assert CANONICAL_HOSTNAME == "roshi.telegram.local"
    assert CANONICAL_URL == "https://roshi.telegram.local"
    assert DEFAULT_DASHBOARD_PORT == 8824


def test_os_native_storage_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    assert get_service_root() == (tmp_path / "twin_home" / "telegram").resolve()


def test_smart_app_control_safe_process_identity(tmp_path: Path) -> None:
    # Ensure zero runtime PE .exe patching on Windows
    venv_dir = tmp_path / "venv"
    scripts = venv_dir / "Scripts"
    scripts.mkdir(parents=True)
    fake_py = scripts / "python.exe"
    fake_py.write_bytes(b"MZ-synthetic")
    launcher, _env = ensure_branded_launcher(
        plugin_id=SERVICE_ID,
        display_name="Roshi's Telegram MCP",
        venv_dir=venv_dir,
    )
    # Must never copy/create a custom .exe next to python.exe on Windows
    assert not (scripts / f"{SERVICE_ID}.exe").exists()
    identity = apply_current_process_identity(SERVICE_ID, "Roshi's Telegram MCP")
    assert identity["pe_patched"] is False
    if launcher.name == "python.exe":
        assert launcher == fake_py


def test_encrypted_bot_and_user_session_roundtrip(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=cfg)
    fake_bot_tok = "123456789:AAFakeSyntheticBotTokenValue_0123456789abcdef"
    res = store_telegram_bot_credentials(
        account_id="bot_api:demo",
        bot_token=fake_bot_tok,
        display_name="Demo Bot",
        handle="@demo_bot",
        vault=vault,
        config_dir=cfg,
    )
    assert res["token_configured"] is True
    assert fake_bot_tok not in json.dumps(res)
    raw_disk = Path(res["storage_path"]).read_text(encoding="utf-8")
    assert fake_bot_tok not in raw_disk
    loaded = load_telegram_credentials("bot_api:demo", cfg)
    assert loaded["bot_token"] == fake_bot_tok
    assert _scrub_tokens(f"err token={fake_bot_tok}") == "err token=[REDACTED-TG-BOT-TOKEN]"

    fake_sess = "1BVtsOHoBu_synthetic_session_string_abcdef"
    sres = store_telegram_user_session(
        account_id="mtproto_user:demo",
        api_id=999999,
        api_hash="synthetic_api_hash_value_0001",
        session_string=fake_sess,
        vault=vault,
        config_dir=cfg,
    )
    assert sres["token_configured"] is True
    assert fake_sess not in json.dumps(sres)
    assert load_telegram_credentials("mtproto_user:demo", cfg)["session_string"] == fake_sess


def test_encrypted_json_helper(tmp_path: Path) -> None:
    p = tmp_path / "secret.enc.json"
    write_encrypted_json(p, {"token": "synthetic_secret_987", "n": 7}, config_dir=tmp_path)
    assert "synthetic_secret_987" not in p.read_text(encoding="utf-8")
    assert read_encrypted_json(p, config_dir=tmp_path) == {"token": "synthetic_secret_987", "n": 7}


def test_policy_lock_redaction_and_mutation_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    pol = TelegramPolicy(
        locked=True,
        read_only_mode=False,
        require_dry_run_confirmation=True,
        ignored_chats=["Private Group"],
        ignored_keywords=["classified"],
    )
    save_policy(pol, cfg, from_cli=True)

    loaded = load_policy(cfg)
    assert loaded.locked is True
    with pytest.raises(PolicyLockedError):
        save_policy(TelegramPolicy(locked=False), cfg, from_cli=False)

    loaded.assert_mutation_allowed("send_telegram_message", chat_type="group", dry_run=True, confirm=False)
    with pytest.raises(PolicyViolationError):
        loaded.assert_mutation_allowed("send_telegram_message", chat_type="group", dry_run=False, confirm=False)
    loaded.assert_mutation_allowed("send_telegram_message", chat_type="group", dry_run=False, confirm=True)

    fake_tok = "987654321:AAFakeSyntheticTokenForRedaction_1234567890"
    sample = f"Login code: 739104 and bot token {fake_tok}"
    redacted = loaded.redact_text(sample)
    assert "739104" not in redacted
    assert fake_tok not in redacted


def test_vault_chats_topics_messages_media_watch_and_export(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=cfg)

    vault.upsert_account(account_id="bot_api:demo", connection_mode="bot_api", display_name="Demo Bot")
    vault.add_watch_rule(name="Release Watch", chat_type="all", keyword="release")

    forum = vault.upsert_chat(
        chat_type="forum",
        account_id="bot_api:demo",
        external_chat_id="-1001234567890",
        title="Engineering Forum",
        is_forum=True,
    )
    topic = vault.upsert_topic(
        chat_id=forum["chat_id"],
        external_thread_id="42",
        title="Sprint 29 Release",
        account_id="bot_api:demo",
    )

    m1 = vault.upsert_message(
        chat_id=forum["chat_id"],
        topic_id=topic["topic_id"],
        account_id="bot_api:demo",
        external_message_id="1001",
        sender_name="Jane Doe",
        body="Initial release checklist posted",
        sent_at="2026-12-24T01:00:00Z",
    )
    m2 = vault.upsert_message(
        chat_id=forum["chat_id"],
        topic_id=topic["topic_id"],
        account_id="bot_api:demo",
        external_message_id="1001",
        sender_name="Jane Doe",
        body="Updated release checklist with SHA-256 verification",
        sent_at="2026-12-24T01:00:00Z",
    )
    assert m1["message_id"] == m2["message_id"]
    assert m2["original_text"] == "Initial release checklist posted"
    assert len(m2["edit_history"]) == 1

    assert vault.mark_message_deleted_remotely(m1["message_id"]) is True
    msgs = vault.get_messages(forum["chat_id"], topic_id=topic["topic_id"])
    assert len(msgs) == 1
    assert msgs[0]["deleted_remotely_at"] != ""

    sample_file = tmp_path / "notes.txt"
    sample_file.write_text("synthetic attachment payload", encoding="utf-8")
    med = vault.upsert_media(
        chat_id=forum["chat_id"],
        message_id=m1["message_id"],
        media_type="document",
        file_name="notes.txt",
        mime_type="text/plain",
        local_path=str(sample_file),
    )
    assert med["sha256"] == hashlib.sha256(sample_file.read_bytes()).hexdigest()

    hits = vault.search("verification")
    assert len(hits) >= 1
    assert any(h["item_type"] == "message" for h in hits)

    rules = vault.list_watch_rules()
    assert rules[0]["hits_count"] >= 2

    bundle = vault.export_archive_bundle(output_dir=tmp_path / "exports", label="tg-unit")
    assert bundle["status"] == "exported"
    manifest = json.loads(Path(bundle["manifest_path"]).read_text(encoding="utf-8"))
    assert manifest["counts"]["chats"] == 1
    assert manifest["counts"]["topics"] == 1
    assert manifest["counts"]["messages"] == 1
    assert manifest["counts"]["media"] == 1
    for entry in manifest["files"]:
        fp = Path(bundle["bundle_dir"]) / entry["name"]
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == entry["sha256"]


def test_bot_api_mock_sync_and_dry_run_mutations(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=cfg)
    tok = "112233445:AAFakeSyntheticTokenForMockTransport_123456"
    store_telegram_bot_credentials(account_id="bot_api:mock", bot_token=tok, vault=vault, config_dir=cfg)

    def handler(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        if method == "getMe":
            return httpx.Response(200, json={"ok": True, "result": {"id": 112233445, "is_bot": True, "first_name": "MockBot", "username": "mock_roshi_bot"}})
        if method == "getUpdates":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "result": [
                        {
                            "update_id": 500,
                            "message": {
                                "message_id": 77,
                                "date": 1700000000,
                                "chat": {"id": -1009988, "title": "Core Forum", "type": "supergroup", "is_forum": True},
                                "message_thread_id": 9,
                                "reply_to_message": {"forum_topic_created": {"name": "Deployments"}},
                                "from": {"id": 42, "first_name": "Alex", "username": "alex_dev"},
                                "text": "Bot API sync test message",
                                "document": {"file_id": "fid_1", "file_unique_id": "funiq_1", "file_name": "report.pdf", "mime_type": "application/pdf", "file_size": 1024},
                            },
                        }
                    ],
                },
            )
        if method == "sendMessage":
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 88, "text": "Hello"}})
        if method == "createForumTopic":
            return httpx.Response(200, json={"ok": True, "result": {"message_thread_id": 12, "name": "QA Notes"}})
        if method in ("editMessageText", "deleteMessage", "pinChatMessage", "setMessageReaction"):
            return httpx.Response(200, json={"ok": True, "result": True})
        return httpx.Response(404, json={"ok": False, "description": "Unknown method"})

    client = TelegramBotClient(vault=vault, config_dir=cfg, transport=httpx.MockTransport(handler))
    ver = client.verify_account("bot_api:mock")
    assert ver["status"] == "verified"

    sync_res = client.sync_updates("bot_api:mock")
    assert sync_res["synced"]["messages"] == 1
    assert sync_res["synced"]["topics"] == 1
    assert sync_res["synced"]["media"] == 1

    preview = client.send_message(account_id="bot_api:mock", chat_id="-1009988", body="Preview msg", topic_id="9", dry_run=True)
    assert preview["status"] == "dry_run_preview"
    assert preview["requires_confirmation"] is True

    sent = client.send_message(account_id="bot_api:mock", chat_id="-1009988", body="Live msg", topic_id="9", dry_run=False, confirm=True)
    assert sent["status"] == "sent"

    topic_prev = client.create_forum_topic(account_id="bot_api:mock", chat_id="-1009988", name="QA Notes", dry_run=True)
    assert topic_prev["status"] == "dry_run_preview"
    topic_live = client.create_forum_topic(account_id="bot_api:mock", chat_id="-1009988", name="QA Notes", dry_run=False, confirm=True)
    assert topic_live["status"] == "created"

    react_live = client.manage_message(action="react", account_id="bot_api:mock", chat_id="-1009988", message_id=88, emoji="🚀", dry_run=False, confirm=True)
    assert react_live["status"] == "ok"


def test_offline_telegram_desktop_json_html_and_zip_importer(tmp_path: Path) -> None:
    assert flatten_telegram_text(["Hello ", {"type": "bold", "text": "Telegram"}, "!"]) == "Hello Telegram!"

    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=tmp_path / "state")

    export_dir = tmp_path / "desktop_export"
    (export_dir / "files").mkdir(parents=True)
    doc_file = export_dir / "files" / "spec.md"
    doc_file.write_text("# Synthetic Spec", encoding="utf-8")

    result_json = export_dir / "result.json"
    result_json.write_text(
        json.dumps(
            {
                "chats": {
                    "list": [
                        {
                            "name": "Dev Channel",
                            "type": "public_channel",
                            "id": 100555,
                            "messages": [
                                {
                                    "id": 1,
                                    "type": "message",
                                    "date": "2026-12-20T10:00:00",
                                    "from": "Dev Channel",
                                    "text": ["Channel ", {"type": "hashtag", "text": "#launch"}, " update"],
                                    "file": "files/spec.md",
                                    "mime_type": "text/markdown",
                                }
                            ],
                        },
                        {
                            "name": "Community Forum",
                            "type": "public_supergroup",
                            "id": 200777,
                            "is_forum": True,
                            "messages": [
                                {
                                    "id": 10,
                                    "type": "service",
                                    "action": "topic_created",
                                    "title": "Bug Reports",
                                    "date": "2026-12-20T11:00:00",
                                },
                                {
                                    "id": 11,
                                    "type": "message",
                                    "topic_id": 10,
                                    "date": "2026-12-20T11:05:00",
                                    "from": "John Smith",
                                    "text": "Found a clean offline import path",
                                },
                            ],
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    res_json = import_telegram_export(vault, result_json)
    assert res_json["totals"]["chats"] == 2
    assert res_json["totals"]["topics"] == 1
    assert res_json["totals"]["messages"] == 2
    assert res_json["totals"]["media"] == 1

    # HTML export import inside a ZIP
    html_doc = """<!DOCTYPE html><html><body>
    <div class="page_header"><div class="text bold">HTML Archive Chat</div></div>
    <div class="message default clearfix" id="message91">
      <div class="body"><div class="pull_right date details" title="24.12.2026 09:00:00">09:00</div>
      <div class="from_name">Taylor Kim</div><div class="text">Imported from Telegram HTML export</div></div>
    </div></body></html>"""
    zip_path = tmp_path / "tg_html.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("messages.html", html_doc)

    res_zip = import_telegram_export(vault, zip_path)
    assert res_zip["totals"]["chats"] == 1
    assert res_zip["totals"]["messages"] == 1
    assert len(vault.search("HTML export")) >= 1


def test_browser_controller_dry_run_preview(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=cfg)
    ctrl = TelegramBrowserController(vault=vault, config_dir=cfg)
    prev = ctrl.send_browser_message(chat_title_or_url="Saved Messages", body="Dry-run note", dry_run=True)
    assert prev["status"] == "dry_run_preview"
    assert prev["requires_confirmation"] is True


def test_browser_sync_preserves_media_only_messages_and_clears_indicator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "state"
    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=cfg)
    ctrl = TelegramBrowserController(vault=vault, config_dir=cfg)

    class FakePage:
        url = "https://web.telegram.org/k/#@media_group"

        def __init__(self, *, fail_eval: bool = False) -> None:
            self.cleared = 0
            self.closed = 0
            self.last_js = ""
            self.fail_eval = fail_eval

        def evaluate(self, js_code: str, *_args: object) -> dict[str, object]:
            self.last_js = js_code
            if self.fail_eval:
                raise RuntimeError("simulated evaluation failure")
            return {
                "url": self.url,
                "activeTitle": "Media Drops",
                "chats": [{"peerId": "-10042", "title": "Media Drops", "snippet": "", "unread": 0, "chatType": "supergroup", "isForum": False}],
                "messages": [
                    {
                        "mid": "101",
                        "sender": "Alice",
                        "body": "",
                        "attachments": [
                            {
                                "kind": "photo",
                                "media_type": "photo",
                                "name": "diagram.png",
                                "alt": "diagram.png",
                                "src": "blob:https://web.telegram.org/photo-101",
                                "url": "blob:https://web.telegram.org/photo-101",
                            }
                        ],
                    },
                    {
                        "mid": "102",
                        "sender": "Bob",
                        "body": "",
                        "attachments": [
                            {
                                "kind": "voice",
                                "media_type": "voice",
                                "name": "Voice message 0:09",
                                "aria_label": "Voice message 0:09",
                                "src": "blob:https://web.telegram.org/voice-102",
                                "url": "blob:https://web.telegram.org/voice-102",
                            }
                        ],
                    },
                    {
                        "mid": "103",
                        "sender": "Carol",
                        "body": "",
                        "attachments": [
                            {
                                "kind": "document",
                                "media_type": "document",
                                "name": "report.pdf",
                                "title": "report.pdf",
                                "href": "blob:https://web.telegram.org/doc-103",
                                "url": "blob:https://web.telegram.org/doc-103",
                            }
                        ],
                    },
                    {
                        "mid": "104",
                        "sender": "Empty",
                        "body": "",
                        "attachments": [],
                    },
                ],
            }

        def clear_indicator(self) -> None:
            self.cleared += 1

        def close(self) -> None:
            self.closed += 1

    page_ok = FakePage()
    monkeypatch.setattr(
        ctrl,
        "_open_bridge_page",
        lambda **_kw: (object(), page_ok, {"browser": "chrome", "profile_directory": "Default", "opened_new": True}),
    )
    res = ctrl.sync_browser(limit=20)
    assert res["status"] == "synced"
    assert res["synced"]["messages"] == 3
    assert res["synced"]["media"] == 3
    assert page_ok.cleared == 1
    assert page_ok.closed == 1
    assert "if (!body && attachments.length === 0) continue;" in page_ok.last_js

    chats = vault.list_chats()
    media_chat = next(c for c in chats if c["title"] == "Media Drops")
    msgs = vault.get_messages(media_chat["chat_id"])
    assert len(msgs) == 3
    by_mid = {m["external_message_id"]: m for m in msgs}
    assert by_mid["101"]["body"] == ""
    assert by_mid["101"]["attachments"][0]["alt"] == "diagram.png"
    assert by_mid["102"]["attachments"][0]["aria_label"] == "Voice message 0:09"
    assert by_mid["103"]["attachments"][0]["title"] == "report.pdf"

    media_rows = vault.list_media(chat_id=media_chat["chat_id"])
    assert len(media_rows) == 3
    assert {m["media_type"] for m in media_rows} == {"photo", "voice", "document"}
    assert len(vault.search("report.pdf")) >= 1

    # Even if evaluate raises, clear_indicator() and close() for opened tab must still execute.
    page_err = FakePage(fail_eval=True)
    monkeypatch.setattr(
        ctrl,
        "_open_bridge_page",
        lambda **_kw: (object(), page_err, {"browser": "chrome", "profile_directory": "Default", "opened_new": False}),
    )
    with pytest.raises(RuntimeError, match="simulated evaluation failure"):
        ctrl.sync_browser(limit=10)
    assert page_err.cleared == 1
    assert page_err.closed == 0


def test_browser_send_clears_indicator_on_success_missing_and_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "state"
    vault = TelegramVault(db_path=tmp_path / "vault" / "tg.db", config_dir=cfg)
    ctrl = TelegramBrowserController(vault=vault, config_dir=cfg)

    class FakeLocator:
        def __init__(self, *, count_val: int = 1, fail_click: bool = False) -> None:
            self._count = count_val
            self._fail_click = fail_click
            self.filled = ""

        @property
        def last(self) -> "FakeLocator":
            return self

        def count(self) -> int:
            return self._count

        def click(self) -> None:
            if self._fail_click:
                raise RuntimeError("click exploded")

        def fill(self, value: str) -> None:
            self.filled = value

    class FakeKeyboard:
        def __init__(self) -> None:
            self.pressed: list[str] = []

        def press(self, key: str) -> None:
            self.pressed.append(key)

    class FakeSendPage:
        def __init__(self, *, count_val: int = 1, fail_click: bool = False) -> None:
            self.cleared = 0
            self.closed = 0
            self.gotourls: list[str] = []
            self.keyboard = FakeKeyboard()
            self._loc = FakeLocator(count_val=count_val, fail_click=fail_click)

        def goto(self, url: str) -> None:
            self.gotourls.append(url)

        def locator(self, _sel: str) -> FakeLocator:
            return self._loc

        def clear_indicator(self) -> None:
            self.cleared += 1

        def close(self) -> None:
            self.closed += 1

    # 1. Successful send on existing tab (opened_new=False -> clears indicator, does NOT close user's tab)
    p_sent = FakeSendPage(count_val=1)
    monkeypatch.setattr(
        ctrl,
        "_open_bridge_page",
        lambda **_kw: (object(), p_sent, {"browser": "chrome", "profile_directory": "Default", "opened_new": False}),
    )
    res_sent = ctrl.send_browser_message(chat_title_or_url="Saved Messages", body="Hello!", dry_run=False, confirm=True)
    assert res_sent["status"] == "sent"
    assert p_sent.cleared == 1
    assert p_sent.closed == 0
    assert p_sent.keyboard.pressed == ["Enter"]

    # 2. Missing composer on newly opened tab (opened_new=True -> clears indicator AND closes tab)
    p_missing = FakeSendPage(count_val=0)
    monkeypatch.setattr(
        ctrl,
        "_open_bridge_page",
        lambda **_kw: (object(), p_missing, {"browser": "chrome", "profile_directory": "Default", "opened_new": True}),
    )
    res_missing = ctrl.send_browser_message(chat_title_or_url="https://web.telegram.org/k/#1", body="Hello!", dry_run=False, confirm=True)
    assert res_missing["status"] == "composer_not_found"
    assert p_missing.gotourls == ["https://web.telegram.org/k/#1"]
    assert p_missing.cleared == 1
    assert p_missing.closed == 1

    # 3. Exception mid-send -> still clears indicator in finally
    p_err = FakeSendPage(count_val=1, fail_click=True)
    monkeypatch.setattr(
        ctrl,
        "_open_bridge_page",
        lambda **_kw: (object(), p_err, {"browser": "chrome", "profile_directory": "Default", "opened_new": True}),
    )
    with pytest.raises(RuntimeError, match="click exploded"):
        ctrl.send_browser_message(chat_title_or_url="Saved Messages", body="Boom", dry_run=False, confirm=True)
    assert p_err.cleared == 1
    assert p_err.closed == 1


def test_hosting_intranet_lan_share_and_dashboard_http(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    st = get_hosting_status(cfg, port=8824)
    assert st["mode"] == "local_only"
    assert st["canonical_url"] == "https://roshi.telegram.local/"
    assert st["port"] == 8824

    ok, _ = authorize_request("192.168.1.50", {}, cfg)
    assert ok is False

    lan = enable_intranet(cfg, port=8824)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True

    raw_tok = json.loads((cfg / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
    assert raw_tok not in json.dumps(lan)
    ok_b, reason_b = authorize_request("192.168.1.50", {"Authorization": f"Bearer {raw_tok}"}, cfg)
    assert ok_b is True and reason_b == "bearer"

    rot = rotate_token(cfg, port=8824)
    assert rot["token_preview"] != lan["token_preview"]
    ok_old, _ = authorize_request("192.168.1.50", {"Authorization": f"Bearer {raw_tok}"}, cfg)
    assert ok_old is False

    disable_intranet(cfg, port=8824)

    httpd, actual_port = serve_dashboard(port=0, state_dir=cfg, vault_path=tmp_path / "vault" / "tg.db", blocking=False)
    try:
        base = f"http://127.0.0.1:{actual_port}"
        with urllib.request.urlopen(f"{base}/api/v1/health", timeout=3) as r:
            health = json.loads(r.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["canonical_url"] == "https://roshi.telegram.local/"

        with urllib.request.urlopen(f"{base}/", timeout=3) as r:
            html_body = r.read().decode("utf-8")
        assert "Roshi's Telegram Studio" in html_body
        assert "toggleTheater()" in html_body
        assert "toggleFullscreen()" in html_body
        assert "mokugyo.png" in html_body

        with urllib.request.urlopen(f"{base}/manifest.webmanifest", timeout=3) as r:
            manifest = json.loads(r.read().decode("utf-8"))
        assert manifest["name"] == "Roshi's Telegram Studio"

        with urllib.request.urlopen(f"{base}/api/v1/hosting/share", timeout=3) as r:
            share = json.loads(r.read().decode("utf-8"))
        assert share["intranet_enabled"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ecosystem_registration_auto_start_false(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict] = []

    def fake_http_json(method: str, url: str, payload=None, timeout: float = 0.7):
        if url.endswith("/api/v1/health"):
            return {"status": "ok"}
        if url.endswith("/api/v1/servers"):
            captured.append(payload)
            return {"status": "ok"}
        return None

    monkeypatch.setattr("telegram_mcp.roshi_ecosystem._http_json", fake_http_json)
    res = register_with_server_manager(port=8824)
    assert res["registered"] is True
    assert captured[0]["port"] == 8824
    assert captured[0]["local_hostname"] == "roshi.telegram.local"
    assert captured[0]["auto_start"] is False


def test_desktop_app_helpers_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = build_web_manifest()
    assert manifest["start_url"] == "/"
    assert "self.addEventListener" in SERVICE_WORKER_JS

    monkeypatch.setattr(
        "telegram_mcp.desktop_app.ensure_service_started_via_server_manager",
        lambda **kw: {"started": False},
    )
    monkeypatch.setattr(
        "telegram_mcp.desktop_app.ensure_canonical_hostname_viable",
        lambda **kw: {"viable": False, "hostname": "roshi.telegram.local"},
    )
    res = open_dashboard_window()
    assert res["status"] == "hostname_not_viable"
    assert res["canonical_url"] == "https://roshi.telegram.local/"

    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "cli_home"))
    rc = cli_main(["hosting", "status"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["canonical_url"] == "https://roshi.telegram.local/"
    assert out["port"] == 8824
