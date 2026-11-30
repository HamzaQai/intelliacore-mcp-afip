# `@intelliacore/mcp-afip` (`v1.3.0`)

**Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it.**

Official [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Intelliacore** (`https://intelliacore.fr/en/` · `https://api.intelliacore.fr`) — equipping Claude Desktop, Cursor, Windsurf, OpenAI Agents, Antigravity, LangGraph, and autonomous x402 agents with **12 fraud-intelligence tools** across **Threat Check API**, **Brand Watch**, and **Supplier & Invoice Check**.

## Why Intelliacore

- **Proven vs. Reported, with Origin & Date**: Separates **proven** findings (`confirmed` / `published` backed by deterministic proof rules and dual human review) from **reported** sightings on permissive open threat lists (`reported`), always with source origin and observation date across **over 2 million entries from public threat lists and our proof rules**.
- **Zero-Key Instant Start**: 4 public tools (`afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`, `afip_threat_explorer`) work **immediately without an API key**.
- **Dual Transport**: Run locally via `stdio` (`npx -y @intelliacore/mcp-afip`) or connect zero-install over **Remote Streamable HTTP** (`https://api.intelliacore.fr/mcp`).

---

## 12 Tools Included (`v1.3.0`)

| # | Tool | Offer | Endpoint | Auth | Capability |
| :-: | --- | --- | --- | :---: | --- |
| 1 | `afip_screen_identifier` | **Threat Check API** | `POST /api/v1/screening/check` | `AFIP_API_KEY` / `x402` | Check an IBAN, E.164 phone, 7-chain crypto wallet (`BTC/ETH/TRX/LTC/XRP/TON/SOL`), domain, URL, Unicode/Punycode email, or BIC in `< 50 ms`. |
| 2 | `afip_screen_batch` | **Threat Check API** | `POST /api/v1/screening/batch` | `AFIP_API_KEY` / `x402` | Check 1 to 100 mixed identifiers in one synchronous call. |
| 3 | `afip_inspect_rib_or_invoice` | **Supplier & Invoice Check** | `POST /api/v1/acquisition/inspect-document` | Optional (Free) | Zero-storage Supplier & Invoice Check in RAM: ISO 7064 Mod-97, IBAN/BIC alignment, bank/company registries where covered (`not_checked` otherwise — see [Coverage](https://intelliacore.fr/en/coverage/)), and `%%EOF >= 3` PDF edit markers (`<= 5 MB`). |
| 4 | `afip_inspect_email_eml` | **Supplier & Invoice Check** | `POST /api/v1/acquisition/ingest-eml` | Optional (Free) | Zero-network `.eml` header & MIME body check: SPF/DKIM/DMARC failures, Reply-To BEC redirects, and suspicious links. |
| 5 | `afip_inspect_sms_whatsapp` | **Threat Check API** | `POST /api/v1/acquisition/whatsapp-assistant` | Optional (Free) | Multi-lingual SMS & chat lure analyzer + URL, IBAN, phone, and wallet extraction. |
| 6 | `afip_storefront_audit` | **Threat Check API** | `POST /api/v1/self-serve/storefront-audit` | `AFIP_API_KEY` / `x402` | Merchant & e-commerce website risk check: open-list matches, lookalike cues, and live DNS/HTTP status. |
| 7 | `afip_company_kyb_check` | **Supplier & Invoice Check** | `GET /api/v1/self-serve/regulator-cross-check` | `AFIP_API_KEY` / `x402` | Corporate registry & public warning-list cross-check where covered (`not_checked` when no local registry is connected). |
| 8 | `afip_brand_impersonation_scan` | **Brand Watch** | `POST /api/v1/self-serve/brand-monitor` | `AFIP_API_KEY` / `x402` | Typosquatting, Punycode homograph & lookalike domain radar across CT logs (`crt.sh`) & open lists with official-domain exclusion. *(Recurring monitoring subscriptions: coming soon.)* |
| 9 | `afip_crypto_wallet_intel` | **Threat Check API** | `POST /api/v1/self-serve/crypto-intel` | `AFIP_API_KEY` / `x402` | 5-chain OFAC SDN check + live `BTC` / `ETH` / `TRX` RPC balance, activity, and BTC 1-hop outbound recipients. |
| 10 | `afip_threat_explorer` | **Threat Check API** | `GET /api/v1/self-serve/explorer` | Optional (Tiered) | Query the Intelliacore Base & attributed open-list sightings for a domain, brand slug, wallet, or IP cluster. |
| 11 | `afip_copilot_takedown_brief` | **Brand Watch** | `POST /api/v1/self-serve/copilot-investigate` | `AFIP_API_KEY` / `x402` | Multi-layer technical brief + registrar/hosting abuse notice draft. |
| 12 | `afip_mutualize_signal` | **Threat Check API** | `POST /api/v1/acquisition/mutualize` | `AFIP_API_KEY` | Give-to-Get B2B corroborated signal contribution (`+25` to `+250` bonus check credits). |

> **Governance**: Every output is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Missing score = `not_measured` (`null`), inconclusive = `inconclusive`, unconnected country sub-check = `not_checked`.

---

## Quickstart

### Option A — Local `stdio` via `npx`

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "npx",
      "args": ["-y", "@intelliacore/mcp-afip"],
      "env": {
        "AFIP_API_KEY": "afip_your_key_optional_for_public_tools",
        "AFIP_API_URL": "https://api.intelliacore.fr"
      }
    }
  }
}
```

### Option B — Zero-Install Remote Streamable HTTP (`https://api.intelliacore.fr/mcp`)

```json
{
  "mcpServers": {
    "intelliacore-remote": {
      "type": "streamable-http",
      "url": "https://api.intelliacore.fr/mcp",
      "headers": {
        "X-API-Key": "afip_your_key"
      }
    }
  }
}
```
