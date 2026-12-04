# `@intelliacore/mcp-afip` (`v1.3.0`)

[![@intelliacore/mcp-afip MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip/badges/card.svg)](https://glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip)
[![Intelliacore Fraud Intelligence MCP connector – tool definition quality and endpoint health on Glama](https://glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip)

**Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it.**

Published on **[npm](https://www.npmjs.com/package/@intelliacore/mcp-afip)** (`npx -y @intelliacore/mcp-afip`) and listed in the **[Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=intelliacore)** (`io.github.HamzaQai/intelliacore-afip`) — official [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Intelliacore** (`https://intelliacore.fr/en/` · `https://api.intelliacore.fr`) equipping Claude Desktop, Claude Code, Cursor, VS Code, GitHub Copilot, Windsurf, OpenAI Agents, and LangGraph with **12 fraud-intelligence tools** across **Threat Check API**, **Brand Watch**, and **Supplier & Invoice Check**.

- **Ready-to-paste prompts**: see [`RECIPES.md`](./RECIPES.md) (pre-wire IBAN/EML BEC check, brand lookalike scan, crypto 7-chain + OFAC screening).

## Try Online & Quality Score (Glama)

You can inspect and test **Intelliacore Fraud Intelligence** directly in your browser before installing it:

- **Glama MCP Server Listing**: [glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip](https://glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip) — browse all 12 tools, inspect the license & quality score, and test the server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).
- **Glama Remote MCP Connector**: [glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip](https://glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip) — live Streamable HTTP endpoint health (`https://api.intelliacore.fr/mcp`) and one-click client install.

## Why Intelliacore

- **Proven vs. Reported, with Origin & Date**: Separates **proven** findings (`confirmed` / `published` backed by deterministic proof rules and dual human review) from **reported** sightings on permissive open threat lists (`reported`), always with source origin and observation date across **over 2 million entries from public threat lists and our proof rules**.
- **Zero-Key Instant Start**: 4 public tools (`afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`, `afip_threat_explorer`) work **immediately without an API key**.
- **Dual Transport**: Run locally via `stdio` (`npx -y @intelliacore/mcp-afip`) or connect zero-install over **Remote Streamable HTTP** (`https://api.intelliacore.fr/mcp`).

---

## 12 Tools Included (`v1.3.0`)

| # | Tool | Offer | Endpoint | Auth | Capability |
| :-: | --- | --- | --- | :---: | --- |
| 1 | `afip_screen_identifier` | **Threat Check API** | `POST /api/v1/screening/check` | `AFIP_API_KEY` / `x402` | Check an IBAN, E.164 phone, 7-chain crypto wallet (`BTC/ETH/TRX/LTC/XRP/TON/SOL`), domain, URL, Unicode/Punycode email, or BIC. |
| 2 | `afip_screen_batch` | **Threat Check API** | `POST /api/v1/screening/batch` | `AFIP_API_KEY` / `x402` | Check 1 to 100 mixed identifiers in one synchronous call. |
| 3 | `afip_inspect_rib_or_invoice` | **Supplier & Invoice Check** | `POST /api/v1/acquisition/inspect-document` | Optional (Free) | Zero-storage Supplier & Invoice Check in RAM: ISO 7064 Mod-97, IBAN/BIC alignment, bank/company registries where covered (`not_checked` otherwise — see [Coverage](https://intelliacore.fr/en/coverage/)), and `%%EOF >= 3` PDF edit markers (`<= 5 MB`). |
| 4 | `afip_inspect_email_eml` | **Supplier & Invoice Check** | `POST /api/v1/acquisition/ingest-eml` | Optional (Free) | Zero-network `.eml` header & MIME body check: SPF/DKIM/DMARC failures, Reply-To BEC redirects, and suspicious links. |
| 5 | `afip_inspect_sms_whatsapp` | **Threat Check API** | `POST /api/v1/acquisition/whatsapp-assistant` | Optional (Free) | Multi-lingual SMS & chat lure analyzer + URL, IBAN, phone, and wallet extraction. |
| 6 | `afip_storefront_audit` | **Threat Check API** | `POST /api/v1/self-serve/storefront-audit` | `AFIP_API_KEY` / `x402` | Merchant & e-commerce website risk check: live RDAP domain age, TLS certificate, DNS MX/SPF/DMARC, lexical ML (`v4`), open-list matches, and live HTTP status. |
| 7 | `afip_company_kyb_check` | **Supplier & Invoice Check** | `GET /api/v1/self-serve/regulator-cross-check` | `AFIP_API_KEY` / `x402` | Corporate registry & public warning-list cross-check: France (`INSEE/SIRENE`), UK (`Companies House`), EU VAT (`VIES`), global `GLEIF LEI`, and 11-country bank directory (`not_checked` when unconnected). |
| 8 | `afip_brand_impersonation_scan` | **Brand Watch** | `POST /api/v1/self-serve/brand-monitor` | `AFIP_API_KEY` / `x402` | Typosquatting, Punycode homograph & 24-permutation live DNS lookalike radar across CT logs (`crt.sh`) & open lists with official-domain exclusion. *(Recurring monitoring subscriptions: coming soon.)* |
| 9 | `afip_crypto_wallet_intel` | **Threat Check API** | `POST /api/v1/self-serve/crypto-intel` | `AFIP_API_KEY` / `x402` | 5-chain OFAC SDN check + live `BTC` / `ETH` / `TRX` / `SOL` / `TON` RPC balance, activity, and BTC 1-hop outbound recipients. |
| 10 | `afip_threat_explorer` | **Threat Check API** | `GET /api/v1/self-serve/explorer` | Optional (Tiered) | Query the Intelliacore Base & attributed open-list sightings for a domain, brand slug, wallet, or IP cluster. |
| 11 | `afip_copilot_takedown_brief` | **Brand Watch** | `POST /api/v1/self-serve/copilot-investigate` | `AFIP_API_KEY` / `x402` | Multi-layer technical brief + registrar/hosting abuse notice draft. |
| 12 | `afip_mutualize_signal` | **Threat Check API** | `POST /api/v1/acquisition/mutualize` | `AFIP_API_KEY` | Give-to-Get B2B corroborated signal contribution (`+25` to `+250` bonus check credits). |

> **Governance**: Every output is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Missing score = `not_measured` (`null`), inconclusive = `inconclusive`, unconnected country sub-check = `not_checked`.

---

## Quickstart (30 seconds)

### Option A — Zero-Install Remote Streamable HTTP (`https://api.intelliacore.fr/mcp`)

**Claude Code (1 command):**
```bash
claude mcp add --transport http intelliacore https://api.intelliacore.fr/mcp
```

**Cursor / VS Code / Windsurf (`mcp.json`):**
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

### Option B — Local `stdio` from GitHub

```bash
git clone https://github.com/HamzaQai/intelliacore-mcp-afip.git
cd intelliacore-mcp-afip && npm ci && npm run build
```

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "node",
      "args": ["/path/to/intelliacore-mcp-afip/dist/index.js"],
      "env": {
        "AFIP_API_KEY": "afip_your_key_optional_for_public_tools",
        "AFIP_API_URL": "https://api.intelliacore.fr"
      }
    }
  }
}
```

## Get an API Key or Run One-Time Checks

- **Free Sandbox API Key (500 checks/month, no credit card)**: [intelliacore.fr/en/offer/#abonnement-direct](https://intelliacore.fr/en/offer/#abonnement-direct)
- **Prepaid Credit Packs (no subscription — €29 / €99 / €299)**: [intelliacore.fr/en/offer/](https://intelliacore.fr/en/offer/)
- **RapidAPI Hub**: [rapidapi.com/Hamzaqai/api/intelliacore-fraud-intelligence-api2](https://rapidapi.com/Hamzaqai/api/intelliacore-fraud-intelligence-api2)
- **No-Code One-Time Reports (€9–€29 EUR, 1-click live public previews)**: [Supplier & Invoice Check (€19)](https://intelliacore.fr/en/products/supplier-rib-compliance/) · [Brand Watch (€29)](https://intelliacore.fr/en/products/brand-phishing-monitoring/) · [Crypto Wallet & OFAC Check (€19)](https://intelliacore.fr/en/products/crypto-wallet-investigation/) · [Website Audit (€9)](https://intelliacore.fr/en/products/merchant-website-trust-audit/)
- **Engineering Deep-Dive**: [How PostgreSQL `FORCE ROW LEVEL SECURITY` turned a 9.5M-row lookup into a 15s Seq Scan (and our zero-migration fix)](https://dev.to/hamzaqai/how-postgresql-force-row-level-security-turned-a-95m-row-threat-lookup-into-a-15s-seq-scan-and-38c7)
- **Check Coverage & Data Licences**: [intelliacore.fr/en/coverage/](https://intelliacore.fr/en/coverage/) · [intelliacore.fr/en/data-sources/](https://intelliacore.fr/en/data-sources/)
- **Browser Extension (Chrome & Edge MV3, zero tracking)**: [Intelliacore Guardian v2.0 (Chrome Web Store)](https://chromewebstore.google.com/detail/dndekfddancdmcedkkaggdpcnlkaicop)
