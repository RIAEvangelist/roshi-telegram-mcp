"""CLI-lockable privacy, chat-type scope, ignore lists, redaction & outbound-mutation safety policy.

Stored strictly outside source repositories under `<TWiN/Roshi-MCP>/telegram/state/policy.json`.

Security invariants:
  - Outbound mutations (sending messages, editing/deleting/pinning/reacting, creating forum topics)
    ALWAYS default to `dry_run=True` and require explicit `dry_run=False, confirm=True` — AND are
    completely blocked if `read_only_mode=True`.
  - When locked from the CLI (`roshi-telegram-cli policy lock`), no AI agent can weaken
    ignore lists, redaction rules, `read_only_mode`, or allowed chat types.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SUPPORTED_CHAT_TYPES
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Telegram privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Telegram safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {"name": "telegram_bot_token", "pattern": r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b", "replacement": "[REDACTED-TG-BOT-TOKEN]"},
    {"name": "telegram_login_code", "pattern": r"(?i)\b(?:login|verification|security|telegram)\s+code[:\s]+(\d{4,8})\b", "replacement": "[REDACTED-TG-CODE]"},
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


@dataclass
class TelegramPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_dry_run_confirmation: bool = True
    max_batch_mutations: int = 10
    allowed_chat_types: list[str] = field(default_factory=lambda: list(SUPPORTED_CHAT_TYPES))
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_chats: list[str] = field(default_factory=list)
    ignored_users: list[str] = field(default_factory=list)
    ignored_topics: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_dry_run_confirmation": bool(self.require_dry_run_confirmation),
            "max_batch_mutations": int(max(1, self.max_batch_mutations)),
            "allowed_chat_types": [c for c in self.allowed_chat_types if c in SUPPORTED_CHAT_TYPES] or list(SUPPORTED_CHAT_TYPES),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_chats": list(self.ignored_chats),
            "ignored_users": list(self.ignored_users),
            "ignored_topics": list(self.ignored_topics),
            "ignored_keywords": list(self.ignored_keywords),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_chat_type_allowed(self, chat_type: str) -> bool:
        c = str(chat_type or "").strip().lower()
        if not c:
            return True
        return c in {x.strip().lower() for x in self.allowed_chat_types}

    def assert_chat_type_allowed(self, chat_type: str) -> None:
        if chat_type and not self.is_chat_type_allowed(chat_type):
            raise PolicyViolationError(
                f"Chat type {chat_type!r} is disabled in Roshi's Telegram MCP privacy policy."
            )

    def is_ignored(
        self,
        *,
        account_id: str = "",
        chat_id: str = "",
        chat_title: str = "",
        user: str = "",
        topic_id: str = "",
        text: str = "",
    ) -> bool:
        if account_id and account_id.strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if chat_id and chat_id.strip().lower() in {c.strip().lower() for c in self.ignored_chats}:
            return True
        if chat_title:
            low_ct = chat_title.strip().lower()
            for pat in self.ignored_chats:
                clean = pat.strip().lower()
                if clean and clean in low_ct:
                    return True
        if user:
            low_u = user.strip().lower()
            for pat in self.ignored_users:
                clean = pat.strip().lower()
                if clean and clean in low_u:
                    return True
        if topic_id and topic_id.strip().lower() in {t.strip().lower() for t in self.ignored_topics}:
            return True
        if text:
            low_t = text.lower()
            for kw in self.ignored_keywords:
                clean = kw.strip().lower()
                if clean and clean in low_t:
                    return True
        return False

    def assert_allowed(
        self,
        *,
        chat_type: str = "",
        account_id: str = "",
        chat_id: str = "",
        chat_title: str = "",
        user: str = "",
        topic_id: str = "",
        text: str = "",
    ) -> None:
        if chat_type:
            self.assert_chat_type_allowed(chat_type)
        if self.is_ignored(
            account_id=account_id,
            chat_id=chat_id,
            chat_title=chat_title,
            user=user,
            topic_id=topic_id,
            text=text,
        ):
            raise PolicyViolationError(
                "Access blocked by local Roshi Telegram MCP privacy/ignore policy."
            )

    def assert_mutation_allowed(
        self,
        operation: str,
        *,
        chat_type: str = "",
        dry_run: bool = True,
        confirm: bool = False,
        account_id: str = "",
        chat_id: str = "",
        chat_title: str = "",
        user: str = "",
        topic_id: str = "",
    ) -> None:
        self.assert_allowed(
            chat_type=chat_type,
            account_id=account_id,
            chat_id=chat_id,
            chat_title=chat_title,
            user=user,
            topic_id=topic_id,
        )
        if not dry_run:
            if self.read_only_mode:
                raise PolicyViolationError(
                    f"Mutation {operation!r} blocked: Roshi's Telegram MCP is currently in read_only_mode."
                )
            if self.require_dry_run_confirmation and not confirm:
                raise PolicyViolationError(
                    f"Mutation {operation!r} requires explicit confirmation (dry_run=False, confirm=True) "
                    "after reviewing a dry_run preview."
                )

    def redact_text(self, text: str) -> str:
        out = str(text or "")
        if not out:
            return out
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> TelegramPolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return TelegramPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return TelegramPolicy()
        allowed = [
            str(c).strip().lower()
            for c in raw.get("allowed_chat_types", list(SUPPORTED_CHAT_TYPES))
            if str(c).strip().lower() in SUPPORTED_CHAT_TYPES
        ]
        return TelegramPolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=bool(raw.get("read_only_mode", False)),
            require_dry_run_confirmation=bool(raw.get("require_dry_run_confirmation", True)),
            max_batch_mutations=int(max(1, raw.get("max_batch_mutations", 10))),
            allowed_chat_types=allowed or list(SUPPORTED_CHAT_TYPES),
            ignored_accounts=[str(x) for x in raw.get("ignored_accounts", []) if str(x).strip()],
            ignored_chats=[str(x) for x in raw.get("ignored_chats", []) if str(x).strip()],
            ignored_users=[str(x) for x in raw.get("ignored_users", []) if str(x).strip()],
            ignored_topics=[str(x) for x in raw.get("ignored_topics", []) if str(x).strip()],
            ignored_keywords=[str(x) for x in raw.get("ignored_keywords", []) if str(x).strip()],
            redaction_patterns=(
                [r for r in raw.get("redaction_patterns", []) if isinstance(r, dict) and r.get("pattern")]
                or [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
            ),
        )
    except Exception:
        return TelegramPolicy()


def save_policy(policy: TelegramPolicy, config_dir: Path | None = None, *, from_cli: bool = False) -> TelegramPolicy:
    current = load_policy(config_dir)
    if current.locked and not from_cli:
        raise PolicyLockedError(
            "Telegram privacy policy is locked via CLI. Unlock it explicitly from `roshi-telegram-cli policy unlock`."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    data = policy.to_dict()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return load_policy(config_dir)
