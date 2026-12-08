# `@intelliacore/mcp-afip` (`v1.4.0`)

[![@intelliacore/mcp-afip MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip/badges/card.svg)](https://glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip)
[![Intelliacore Fraud Intelligence MCP connector – tool definition quality and endpoint health on Glama](https://glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip)

**Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it.**

Published on **[npm](https://www.npmjs.com/package/@intelliacore/mcp-afip)** (`npx -y @intelliacore/mcp-afip`) and listed in the **[Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=intelliacore)** (`io.github.HamzaQai/intelliacore-afip`) — official [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Intelliacore** (`https://intelliacore.fr/en/` · `https://api.intelliacore.fr`) equipping Claude Desktop, Claude Code, Cursor, VS Code, GitHub Copilot, Windsurf, OpenAI Agents, and LangGraph with **16 fraud-intelligence tools** (**12 native Remote Streamable HTTP tools** + 4 additional local `stdio` tools) across **Threat Check API**, **Brand Watch**, **Supplier & Invoice Check**, and **Document API v1** (PDF, Factur-X/CII/UBL XML, ZIP batch up to 50 invoices, and bank-details-change comparison).

- **Ready-to-paste prompts**: see [`RECIPES.md`](./RECIPES.md) (pre-wire IBAN/EML BEC check, Factur-X/ZIP invoice inspection, bank-details-change diff, brand lookalike scan, crypto 7-chain + OFAC screening).

## Try Online & Quality Score (Glama)

You can inspect and test **Intelliacore Fraud Intelligence** directly in your browser before installing it:

- **Glama MCP Server Listing**: [glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip](https://glama.ai/mcp/servers/HamzaQai/intelliacore-mcp-afip) — browse all 16 tools, inspect the license & quality score, and test the server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).
- **Glama Remote MCP Connector**: [glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip](https://glama.ai/mcp/connectors/io.github.HamzaQai/intelliacore-afip) — live Streamable HTTP endpoint health (`https://api.intelliacore.fr/mcp`) and one-click client install.

## Why Intelliacore

- **Proven vs. Reported, with Origin & Date**: Separates **proven** findings (`confirmed` / `published` backed by deterministic proof rules and dual human review) from **reported** sightings on permissive open threat lists (`reported`), always with source origin and observation date across **over 2 million entries from public threat lists and our proof rules**.
- **Zero-Key Instant Start**: 4 keyless tools work over both Remote HTTP and `stdio` (`afip_catalog_and_pricing`, `afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`), plus `afip_threat_explorer` in public redacted mode over `stdio`.
- **Zero-Storage RAM-Only Document API v1 (New in `v1.4.0`)**: Inspect single PDF or Factur-X/CII/UBL XML invoices (`afip_inspect_invoice`), ZIP archives of up to 50 invoices (`afip_inspect_invoice_batch`), and before/after supplier bank-details changes (`afip_compare_rib_change`) strictly in volatile RAM with retry-safe idempotency keys.
- **Dual Transport**: Connect zero-install over **Remote Streamable HTTP** (`https://api.intelliacore.fr/mcp`, 12 native tools) or run locally via `stdio` (`npx -y @intelliacore/mcp-afip`, all 16 tools).

---

## 16 Tools Included (`v1.4.0`)

| # | Tool | Transport | Offer | Endpoint | Auth | Capability |
| :-: | --- | :---: | --- | --- | :---: | --- |
| 1 | `afip_screen_identifier` | Remote + stdio | **Threat Check API** | `POST /api/v1/screening/check` | `AFIP_API_KEY` / `x402` | Check an IBAN, E.164 phone, 7-chain crypto wallet (`BTC/ETH/TRX/LTC/XRP/TON/SOL`), domain, URL, Unicode/Punycode email, or BIC. |
| 2 | `afip_screen_batch` | stdio | **Threat Check API** | `POST /api/v1/screening/batch` | `AFIP_API_KEY` / `x402` | Check 1 to 100 mixed identifiers in one synchronous call. |
| 3 | `afip_inspect_rib_or_invoice` | Remote + stdio | **Supplier & Invoice Check** | `POST /api/v1/acquisition/inspect-document` | Optional (Free) | Zero-storage Supplier & Invoice Check in RAM (text, PDF `<= 5 MB`, or Factur-X/UBL XML): ISO 7064 Mod-97, IBAN/BIC alignment, bank/company registries where covered (`not_checked` otherwise — see [Coverage](https://intelliacore.fr/en/coverage/)), and `%%EOF >= 3` PDF edit markers. |
| 4 | `afip_inspect_email_eml` | Remote + stdio | **Supplier & Invoice Check** | `POST /api/v1/acquisition/ingest-eml` | Optional (Free) | Zero-network `.eml` header & MIME body check: SPF/DKIM/DMARC failures, Reply-To BEC redirects, and suspicious links. |
| 5 | `afip_inspect_sms_whatsapp` | Remote + stdio | **Threat Check API** | `POST /api/v1/acquisition/whatsapp-assistant` | Optional (Free) | Multi-lingual SMS & chat lure analyzer + URL, IBAN, phone, and wallet extraction. |
| 6 | `afip_storefront_audit` | Remote + stdio | **Threat Check API** | `POST /api/v1/self-serve/storefront-audit` | `AFIP_API_KEY` / `x402` | Merchant & e-commerce website risk check: live RDAP domain age, TLS certificate, DNS MX/SPF/DMARC, lexical ML (`v4`), open-list matches, and live HTTP status. |
| 7 | `afip_company_kyb_check` | Remote + stdio | **Supplier & Invoice Check** | `GET /api/v1/self-serve/regulator-cross-check` | `AFIP_API_KEY` / `x402` | Corporate registry & public warning-list cross-check: France (`INSEE/SIRENE`), UK (`Companies House`), EU VAT (`VIES`), global `GLEIF LEI`, and 11-country bank directory (`not_checked` when unconnected). |
| 8 | `afip_brand_impersonation_scan` | Remote + stdio | **Brand Watch** | `POST /api/v1/self-serve/brand-monitor` | `AFIP_API_KEY` / `x402` | Typosquatting, Punycode homograph & 24-permutation live DNS lookalike radar across CT logs (`crt.sh`) & open lists with official-domain exclusion. *(Recurring monitoring subscriptions: coming soon.)* |
| 9 | `afip_crypto_wallet_intel` | Remote + stdio | **Threat Check API** | `POST /api/v1/self-serve/crypto-intel` | `AFIP_API_KEY` / `x402` | 5-chain OFAC SDN check + live `BTC` / `ETH` / `TRX` / `SOL` / `TON` RPC balance, activity, and BTC 1-hop outbound recipients. |
| 10 | `afip_threat_explorer` | stdio | **Threat Check API** | `GET /api/v1/self-serve/explorer` | Optional (Tiered) | Query the Intelliacore Base & attributed open-list sightings for a domain, brand slug, wallet, or IP cluster. |
| 11 | `afip_copilot_takedown_brief` | stdio | **Brand Watch** | `POST /api/v1/self-serve/copilot-investigate` | `AFIP_API_KEY` / `x402` | Multi-layer technical brief + registrar/hosting abuse notice draft. |
| 12 | `afip_mutualize_signal` | stdio | **Threat Check API** | `POST /api/v1/acquisition/mutualize` | `AFIP_API_KEY` | Give-to-Get B2B corroborated signal contribution (`+25` to `+250` bonus check credits). |
| 13 | `afip_catalog_and_pricing` | Remote + stdio | **Catalog** | `GET /api/v1/catalog` | Free (0 credits) | Return Intelliacore's public machine-readable catalog of products, prepaid credit packs, API credit costs, and endpoints. |
| 14 | `afip_inspect_invoice` | Remote + stdio | **Document API v1** | `POST /api/v1/documents/invoice/inspect` | `AFIP_API_KEY` (15 credits) | Authenticated zero-storage PDF (`<= 10 MiB`) & Factur-X/CII/UBL XML (`<= 2 MB`) invoice check in RAM: XML vs visible PDF consistency, arithmetic totals, IBAN/BIC alignment, and 28 typed signals (idempotent). |
| 15 | `afip_inspect_invoice_batch` | Remote + stdio | **Document API v1** | `POST /api/v1/documents/lot/inspect` | `AFIP_API_KEY` (10 credits/file) | Authenticated zero-storage ZIP batch invoice check in RAM (up to 50 PDF/XML invoices, `<= 25 MiB` ZIP): per-file anomalies + cross-invoice IBAN, entity & duplicate contradictions (idempotent). |
| 16 | `afip_compare_rib_change` | Remote + stdio | **Document API v1** | `POST /api/v1/documents/rib-change/compare` | `AFIP_API_KEY` (20 credits) | Authenticated zero-storage bank-details-change comparison in RAM: compares a new PDF/XML invoice or bank notice against a previous reference document or IBAN, returning a structured diff and two-validator callback checklist (idempotent). |

> **Governance**: Every output is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Missing score = `not_measured` (`null`), inconclusive = `inconclusive`, unconnected country sub-check = `not_checked`.

---

## Quickstart (30 seconds)

### Option A — Zero-Install Remote Streamable HTTP (`https://api.intelliacore.fr/mcp` · 12 Native Tools)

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

### Option B — Local `stdio` via npm (`npx -y @intelliacore/mcp-afip` · All 16 Tools)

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

Or build from source:
```bash
git clone https://github.com/HamzaQai/intelliacore-mcp-afip.git
cd intelliacore-mcp-afip && npm ci && npm run build
```

## Get an API Key, Free Browser Tools, or One-Time Reports

- **Free Sandbox API Key (500 checks/month, no credit card)**: [intelliacore.fr/en/offer/#abonnement-direct](https://intelliacore.fr/en/offer/#abonnement-direct)
- **Prepaid Credit Packs (no subscription, 365-day validity — €29 / €99 / €299)**: [intelliacore.fr/en/offer/](https://intelliacore.fr/en/offer/)
- **Free Zero-Upload Browser Tools (100 % local in your browser)**: [SEPA XML `pain.001` Checker](https://intelliacore.fr/en/tools/sepa-xml-checker/) · [Factur-X / ZUGFeRD / UBL Reader](https://intelliacore.fr/en/tools/factur-x-reader/) · [Supplier CSV Checker](https://intelliacore.fr/en/tools/supplier-csv-checker/)
- **Additional Document API v1 REST Endpoints**: `POST /api/v1/documents/sepa/inspect` (20 credits — ISO 20022 SEPA `pain.001` batch audit up to 500 transfers + optional N vs N-1 diff) & `POST /api/v1/documents/inbound-email/inspect` (15 credits — forwarded `.eml` BEC & PDF/Factur-X triage for n8n/Make/Zapier/Postmark/Mailgun).
- **RapidAPI Hub**: [rapidapi.com/Hamzaqai/api/intelliacore-fraud-intelligence-api2](https://rapidapi.com/Hamzaqai/api/intelliacore-fraud-intelligence-api2)
- **No-Code One-Time A4 Reports (€9–€99 EUR net — VAT not applicable, FR art. 293 B CGI)**: [SEPA XML `pain.001` Batch Audit (€39 / €99)](https://intelliacore.fr/en/products/sepa-pain001-batch-audit/) · [Supplier & Invoice Check (€19)](https://intelliacore.fr/en/products/supplier-rib-compliance/) · [Bank Details Change Double Check (€29)](https://intelliacore.fr/en/products/rib-change-double-check/) · [Invoice Batch Analysis — up to 50 PDF/XML (€39 / €99)](https://intelliacore.fr/en/products/invoice-batch-analysis/) · [Brand Watch (€29)](https://intelliacore.fr/en/products/brand-phishing-monitoring/) · [Crypto Wallet & OFAC Check (€19)](https://intelliacore.fr/en/products/crypto-wallet-investigation/) · [Website Audit (€9)](https://intelliacore.fr/en/products/merchant-website-trust-audit/)
- **Engineering Deep-Dive**: [How PostgreSQL `FORCE ROW LEVEL SECURITY` turned a 9.5M-row lookup into a 15s Seq Scan (and our zero-migration fix)](https://dev.to/hamzaqai/how-postgresql-force-row-level-security-turned-a-95m-row-threat-lookup-into-a-15s-seq-scan-and-38c7)
- **Check Coverage & Data Licences**: [intelliacore.fr/en/coverage/](https://intelliacore.fr/en/coverage/) · [intelliacore.fr/en/data-sources/](https://intelliacore.fr/en/data-sources/)
- **Browser Extension (Chrome & Edge MV3, zero tracking)**: [Intelliacore Guardian (Chrome Web Store)](https://chromewebstore.google.com/detail/dndekfddancdmcedkkaggdpcnlkaicop)
