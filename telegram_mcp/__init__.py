"""Roshi's Telegram MCP — 100% Local-First Hybrid Telegram Integration (Telegram Web via TWiN's Bridge, Bot API / User Session, Offline Export Importer & SHA-256 FTS5 Vault)."""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-telegram-mcp"
SERVICE_NAME = "Roshi's Telegram MCP"
CANONICAL_HOSTNAME = "roshi.telegram.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8824
DEFAULT_MCP_HTTP_PORT = 8924

SUPPORTED_CHAT_TYPES: tuple[str, ...] = (
    "private",
    "group",
    "supergroup",
    "channel",
    "forum",
    "bot",
    "saved",
)

CHAT_TYPE_META: dict[str, dict[str, str]] = {
    "private": {
        "label": "Direct Messages",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#38bdf8",
    },
    "group": {
        "label": "Groups",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#34d399",
    },
    "supergroup": {
        "label": "Supergroups",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#60a5fa",
    },
    "forum": {
        "label": "Forum Topics",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#d4a853",
    },
    "channel": {
        "label": "Channels",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#a78bfa",
    },
    "bot": {
        "label": "Bots",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#f472b6",
    },
    "saved": {
        "label": "Saved Messages",
        "web_url": "https://web.telegram.org/k/",
        "accent": "#f5d27b",
    },
}
