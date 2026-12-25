<!-- mcp-name: io.github.RIAEvangelist/roshi-telegram-mcp -->

<p align="center">
  <a href="site/index.html">
    <img src="assets/roshi-telegram-mcp-header.png" alt="Roshi's Telegram MCP — Telegram Web, Bot API, Topics, Channels, Media & FTS5 Vault" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Telegram MCP</h1>

<p align="center">
  <strong>100% Local-First Hybrid Telegram MCP — Telegram Web (TWiN's Bridge), Bot API &amp; User Session, Offline Desktop JSON/HTML Importer</strong><br/>
  Channels · Groups · Supergroups · Forum Topics · DMs · Media Archive · Watch Rules · SHA-256 SQLite FTS5 Vault · Dry-Run-Safe Studio
</p>

<p align="center">
  <a href="site/index.html"><strong>Docs Source</strong></a> ·
  <a href="site/modes.html">Modes &amp; Importer</a> ·
  <a href="site/tools.html">MCP Tools &amp; CLI</a> ·
  <a href="site/security.html">Privacy &amp; Safety</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> ·
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> ·
  <a href="https://github.com/RIAEvangelist/roshi-telegram-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20OpenClaw%20%7C%20VS%20Code-0e192c?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Windows | macOS | Linux" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-telegram-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-telegram-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-telegram-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-telegram-mcp">Glama Directory</a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-telegram-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-telegram-mcp/badge" alt="Roshi's Telegram MCP on Glama" />
  </a>
</p>

> **100% Local-First Notice:** `roshi-telegram-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All DPAPI/PBKDF2-encrypted Bot tokens, MTProto sessions, SQLite FTS5 vaults, media metadata, watch rules, and SHA-256 export bundles stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\telegram\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/telegram/` on macOS, `~/.local/share/TWiN/Roshi-MCP/telegram/` on Linux). Optional Intranet (LAN) Studio access is strictly opt-in with Bearer authentication and offline QR pairing.

---

## Hybrid Telegram Coverage

| Surface | Telegram Web (`web.telegram.org` via TWiN's Bridge) | Official Bot API / Encrypted User Session | Offline Desktop JSON / HTML Importer |
|---|---|---|---|
| **Direct Messages & Bots** | Live thread & unread sync | `getUpdates` + dry-run-gated `sendMessage` | Full `result.json` & `messages*.html` import |
| **Groups & Supergroups** | Live group extraction | Group sync + edit/delete/pin/react | Rich-text entity flattening & reply chains |
| **Forum Topics** | Topic badge & chat sync | `message_thread_id` + `createForumTopic` | `topic_created` & `reply_to_top_id` mapping |
| **Channels** | Live channel feed sync | `channel_post` updates & broadcasts | Full channel history & forwarded provenance |
| **Media & Files** | Attachment metadata capture | `sendPhoto` / `sendDocument` + `file_id` vault | Photo/video/voice/document SHA-256 indexing |

---

## Key Capabilities

- **First-Class Multi-AI & Open-Source Support**: Built for **Hermes, OpenClaw, goose, Cline, Continue, Ollama/local agents, VS Code / GitHub Copilot, Antigravity, Claude Code, and Codex** via standard MCP (`stdio` + Streamable HTTP), standalone `roshi-telegram-cli`, and a local REST API (`https://roshi.telegram.local/`).
- **TWiN's Bridge First (Zero CDP Prompts, Zero Browser Freeze)**: Uses **TWiN's Bridge MV3** extension first to inspect and sync your signed-in `web.telegram.org` Chrome/Edge session without triggering remote-debugging banners or freezing your browser.
- **DPAPI / Authenticated Encrypted Secret Vault**: Telegram Bot API tokens and optional MTProto user session credentials (`api_id`, `api_hash`, `session_string`) are encrypted at rest via Windows DPAPI (or `0600` PBKDF2-HMAC-SHA256 on macOS/Linux) and scrubbed from all logs and errors.
- **Offline Telegram Desktop JSON & HTML Importer**: Drop any Telegram Desktop `result.json`, `messages*.html`, ZIP archive, or export directory to ingest channels, groups, forum topics, DMs, rich-text entities, and local media SHA-256 hashes into SQLite FTS5.
- **Dry-Run-Gated Mutations & CLI-Locked Privacy Policy**: Every outbound send, edit, delete, pin, reaction, or forum topic creation defaults to `dry_run=True` preview and requires explicit `dry_run=False, confirm=True`. Lock ignore lists, redaction rules, or strict `read_only_mode` from the CLI (`roshi-telegram-cli policy lock`).
- **Roshi's Telegram Studio (`https://roshi.telegram.local/`)**: Assigned port `8824` (`auto_start=False` on-demand in Server Manager), resizable/collapsible side rails, Theater (`T`) and Fullscreen (`F`) modes, Zen Mokugyo loader, offline QR Intranet sharing, and Smart App Control / Avast-safe process identity (zero runtime PE `.exe` patching).

---

## Quick Start

### 1. Install via `pip` or Zero-Touch `bootstrap_mcp.py`

```bash
git clone https://github.com/RIAEvangelist/roshi-telegram-mcp.git
cd roshi-telegram-mcp
pip install -e .
```

### 2. Connect to Any AI Host (Hermes, Antigravity, Claude Code, Codex, VS Code, OpenClaw)

```json
{
  "mcpServers": {
    "roshi-telegram-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-telegram-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 3. Standalone CLI & Studio Dashboard

```bash
roshi-telegram-cli doctor
roshi-telegram-cli import ~/Downloads/ChatExport/result.json
roshi-telegram-cli search "sprint launch"
roshi-telegram-cli hosting open-dashboard
roshi-telegram-cli policy lock
```

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/i18n.js`](site/i18n.js)) and the local Telegram Studio & Intranet sign-in experience ([`telegram_mcp/dashboard.py`](telegram_mcp/dashboard.py), [`telegram_mcp/hosting.py`](telegram_mcp/hosting.py), [`telegram_mcp/lan_share.py`](telegram_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/live status regions, responsive mobile navigation, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, and `hi`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Telegram MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & encrypted messaging archive ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Local Documentation Site Source:** [site/index.html](site/index.html) (`https://roshi.telegram.local/` Studio)

---

## License

MIT © [RIAEvangelist (Roshi)](https://github.com/RIAEvangelist) — see [LICENSE](LICENSE). Commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
