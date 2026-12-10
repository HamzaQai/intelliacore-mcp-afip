# `@intelliacore/mcp-afip` (`v1.5.0`)

**Domain impersonation intelligence, invoice/RIB forensic checks, and multi-entity screening for AI agents.**

Official [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Intelliacore / AFIP** (`https://intelliacore.fr/en/` · `https://api.intelliacore.fr`) — equipping Claude Desktop, Claude Code, Cursor, Windsurf, OpenAI Agents, Antigravity, LangGraph, and autonomous `x402` agents with **20 local `stdio` tools** (including **5 zero-key public tools**) and **16 zero-install Remote Streamable HTTP tools** (`https://api.intelliacore.fr/mcp`).

## Why Intelliacore

- **Proven vs. Reported, with Origin & Date**: Strictly separates **confirmed** corpus entries (backed by deterministic proof rules, CT-logs, and open permissive feeds — `2.15M+` confirmed entries, `99.75 %` domains and URLs) from **quarantined** unverified candidates.
- **Strict Truth Contract**: No match ALWAYS returns `verdict_status: "no_known_evidence"` with a UTC `corpus_checked_at` timestamp (*"no known evidence in the queried corpus as of that date"* — never `"safe"` or `"clean"`). A syntactically valid identifier (IBAN, BIC, phone) proves neither fraud nor authenticity on its own.
- **Zero-Key Instant Start**: 5 public tools (`afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`, `afip_threat_explorer`, `afip_catalog_and_pricing`) work **immediately without an API key**.
- **Dual Transport & Sub-5-Minute Onboarding**: Run locally via `npx -y @intelliacore/mcp-afip` (`stdio`, 20 tools) or connect zero-install over **Remote Streamable HTTP** (`https://api.intelliacore.fr/mcp`, 16 tools).

---

## Express Quickstart (< 5 Minutes)

### Step 1 (30 s) — Provision a Free €0 Sandbox API Key (500 checks/mo + 100 doc credits, no card)

```bash
curl -sS -X POST https://api.intelliacore.fr/api/v1/self-serve/sandbox-key \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@yourcompany.com","organization_name":"Your Company"}'
```

### Step 2 (60 s) — Connect Your Agent

**Option A — Zero-Install Remote Streamable HTTP (`16 tools`, Claude Code 1-liner):**

```bash
claude mcp add --transport http intelliacore https://api.intelliacore.fr/mcp
```

**Cursor / VS Code / Windsurf (`mcp.json` — Remote HTTP):**

```json
{
  "mcpServers": {
    "intelliacore-remote": {
      "type": "streamable-http",
      "url": "https://api.intelliacore.fr/mcp",
      "headers": {
        "X-API-Key": "afip_your_sandbox_or_live_key"
      }
    }
  }
}
```

**Option B — Local `stdio` via `npx` (`20 tools`, including batch screening, Threat Explorer, copilot takedown briefs & mutualization):**

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "npx",
      "args": ["-y", "@intelliacore/mcp-afip"],
      "env": {
        "AFIP_API_KEY": "afip_your_key_optional_for_5_public_tools",
        "AFIP_API_URL": "https://api.intelliacore.fr",
        "AFIP_X402_PAYMENT": ""
      }
    }
  }
}
```

### Step 3 (60 s) — Verify Your First Screening Call via REST

```bash
curl -sS -X POST https://api.intelliacore.fr/api/v1/screening/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: afip_your_key" \
  -d '{"identifier":"bnpparibas-securite-client.com","identifier_type":"domain"}'
```

---

## 20 Local `stdio` Tools (`v1.5.0`)

| # | Tool | Endpoint | Auth | Transport | Capability |
| :-: | --- | --- | :---: | :---: | --- |
| 1 | `afip_screen_identifier` | `POST /api/v1/screening/check` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Screen an IBAN, E.164 phone, 7-chain crypto wallet, domain, URL, email, or BIC. |
| 2 | `afip_screen_batch` | `POST /api/v1/screening/batch` | `AFIP_API_KEY` / `x402` | stdio | Screen 1 to 100 mixed identifiers in a single synchronous request. |
| 3 | `afip_inspect_rib_or_invoice` | `POST /api/v1/acquisition/inspect-document` | **Free (No Key)** | HTTP + stdio | Zero-storage RAM check: ISO 7064 Mod-97, IBAN/BIC alignment, bank routing, `%%EOF >= 3` PDF edit markers (`<= 5 MB`). |
| 4 | `afip_inspect_email_eml` | `POST /api/v1/acquisition/ingest-eml` | **Free (No Key)** | HTTP + stdio | Zero-network `.eml` header & MIME body check: SPF/DKIM/DMARC, Reply-To BEC redirects, links. |
| 5 | `afip_inspect_sms_whatsapp` | `POST /api/v1/acquisition/whatsapp-assistant` | **Free (No Key)** | HTTP + stdio | Multi-lingual SMS/WhatsApp lure detector + URL, IBAN, phone, and wallet extraction. |
| 6 | `afip_storefront_audit` | `POST /api/v1/self-serve/storefront-audit` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Merchant & e-commerce domain check: corpus matches, lookalike cues, DNS/HTTP status. |
| 7 | `afip_company_kyb_check` | `GET /api/v1/self-serve/regulator-cross-check` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Corporate registry & public warning-list cross-check (`not_checked` outside covered jurisdictions). |
| 8 | `afip_brand_impersonation_scan` | `POST /api/v1/self-serve/brand-monitor` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Typosquatting, Punycode homograph & CT-log lookalike radar with official-domain exclusion. |
| 9 | `afip_crypto_wallet_intel` | `POST /api/v1/self-serve/crypto-intel` | `AFIP_API_KEY` / `x402` | HTTP + stdio | 5-chain OFAC SDN check + live `BTC`/`ETH`/`TRX`/`SOL`/`TON` public RPC inspection. |
| 10 | `afip_threat_explorer` | `GET /api/v1/self-serve/explorer` | **Free (Tiered)** | stdio | Query the Intelliacore corpus & attributed open-list sightings for a domain, brand slug, wallet, or IP cluster. |
| 11 | `afip_copilot_takedown_brief` | `POST /api/v1/self-serve/copilot-investigate` | `AFIP_API_KEY` / `x402` | stdio | Technical investigation brief + registrar/hosting abuse notice draft. |
| 12 | `afip_mutualize_signal` | `POST /api/v1/acquisition/mutualize` | `AFIP_API_KEY` | stdio | Give-to-Get B2B corroborated signal contribution (`+25` to `+250` bonus check credits). |
| 13 | `afip_catalog_and_pricing` | `GET /api/v1/catalog` | **Free (No Key)** | HTTP + stdio | Live machine-readable catalog of products, credit packs, plans, and `x402` rates. |
| 14 | `afip_inspect_invoice` | `POST /api/v1/documents/inspect-invoice` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Structured PDF/Factur-X invoice inspection (IBAN, SIRET/VAT, bank routing, `%%EOF`, cross-checks). |
| 15 | `afip_inspect_invoice_batch` | `POST /api/v1/documents/inspect-invoice-batch` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Batch invoice inspection across up to 50 PDF/XML files (`<= 25 MiB` ZIP). |
| 16 | `afip_compare_rib_change` | `POST /api/v1/documents/compare-rib-change` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Side-by-side comparison of historical vs. new supplier RIB/IBAN change requests. |
| 17 | `afip_inspect_sepa_batch` | `POST /api/v1/documents/inspect-sepa-batch` | `AFIP_API_KEY` / `x402` | HTTP + stdio | ISO 20022 SEPA `pain.001` XML transfer batch audit (up to 500 transfers). |
| 18 | `afip_inspect_inbound_email` | `POST /api/v1/documents/inspect-inbound-email` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Deep inbound `.eml` + attached PDF/RIB BEC inspection. |
| 19 | `afip_inspect_tenant_dossier` | `POST /api/v1/documents/inspect-tenant-dossier` | `AFIP_API_KEY` / `x402` | HTTP + stdio | Rental dossier PDF/IBAN/metadata consistency screening. |
| 20 | `afip_check_wallet_balance` | `GET /api/v1/documents/wallet` | `AFIP_API_KEY` | HTTP + stdio | Check remaining prepaid document credits, monthly quotas, and active plan entitlements. |

> **Governance & Truth Contract**: Every output is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Absence of a match returns `verdict_status: "no_known_evidence"` with UTC `corpus_checked_at` (never `"safe"`). Missing score = `not_measured` (`null`), unconnected country registry = `not_checked`.

---

## Self-Serve Pricing (Net — VAT not applicable, art. 293 B CGI)

- **Free Sandbox API Key (€0)**: 500 checks/month + 100 document credits, no credit card → [intelliacore.fr/en/offer/#abonnement-direct](https://intelliacore.fr/en/offer/#abonnement-direct)
- **No-Code One-Time Reports** (100 % credited toward a Treasury Pass or Cabinet Pass via `ICUP-` voucher within 14 days): [Supplier & RIB Check (€19 net)](https://intelliacore.fr/en/products/supplier-rib-compliance/) · [Brand Impersonation & Phishing (€29 net)](https://intelliacore.fr/en/products/brand-phishing-monitoring/) · [Merchant Website Audit (€9 net)](https://intelliacore.fr/en/products/merchant-website-trust-audit/)
- **Prepaid Credit Packs** (valid 365 days, no subscription): **€49 net** (1,000 credits) · **€149 net** (4,000 credits) · **€399 net** (15,000 credits)
- **Monthly Self-Serve Plans**: **Starter €49 net/mo** · **Treasury Pass €129 net/mo** (50k checks + 4,500 doc credits) · **API Growth €199 net/mo** (75k checks + 10,000 doc credits) · **Scale €499 net/mo**
- **Pay-per-request `x402` USDC on Base (`eip155:8453`)**: Pass `AFIP_X402_PAYMENT` or `X-PAYMENT` header on supported commercial endpoints.
- **Coverage, Licences & RapidAPI**: [Coverage](https://intelliacore.fr/en/coverage/) · [Data Sources](https://intelliacore.fr/en/data-sources/) · [RapidAPI Hub](https://rapidapi.com/Hamzaqai/api/intelliacore-fraud-intelligence-api2)
