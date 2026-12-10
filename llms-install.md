# Installing Intelliacore Fraud Intelligence MCP (`@intelliacore/mcp-afip` `v1.5.0`)

This guide allows AI coding assistants (Cline, Roo Code, Claude Code, Cursor, Windsurf, Antigravity) to configure **Intelliacore Fraud Intelligence** in under 5 minutes.

## Option 1 — Zero-Install Remote Streamable HTTP (Recommended, 16 Native Tools)

Add the following entry to your MCP settings (`mcpServers`):

```json
{
  "mcpServers": {
    "intelliacore": {
      "type": "streamable-http",
      "url": "https://api.intelliacore.fr/mcp",
      "headers": {
        "X-API-Key": "${AFIP_API_KEY}"
      }
    }
  }
}
```

Or install in 1 command with Claude Code:

```bash
claude mcp add --transport http intelliacore https://api.intelliacore.fr/mcp
```

- `X-API-Key` is **optional** for the 4 keyless remote HTTP tools (`afip_catalog_and_pricing`, `afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`). Omit `headers` to start immediately with zero API key.
- For all 16 remote native tools (adding `afip_screen_identifier`, `afip_storefront_audit`, `afip_brand_impersonation_scan`, `afip_crypto_wallet_intel`, `afip_company_kyb_check`, `afip_inspect_invoice`, `afip_inspect_invoice_batch`, `afip_compare_rib_change`, `afip_inspect_sepa_batch`, `afip_inspect_inbound_email`, `afip_inspect_tenant_dossier`, and `afip_check_wallet_balance`), provision a free €0 Sandbox key (500 checks/month + 100 doc credits, no credit card) via `POST https://api.intelliacore.fr/api/v1/self-serve/sandbox-key` or at https://intelliacore.fr/en/offer/#abonnement-direct, use prepaid credit packs (€49 / €149 / €399 net, VAT not applicable art. 293 B CGI), subscribe to Treasury Pass (€129 net/mo) or API Growth (€199 net/mo), or settle per request with `x402` USDC on Base (`X-PAYMENT`).

## Option 2 — Local `stdio` via npm (`@intelliacore/mcp-afip`, All 20 Tools)

Requires Node.js `>= 20`. Exposes all **20 tools** (the 16 remote tools plus `afip_screen_batch`, `afip_threat_explorer`, `afip_copilot_takedown_brief`, and `afip_mutualize_signal`, with 5 zero-key public tools):

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "npx",
      "args": ["-y", "@intelliacore/mcp-afip"],
      "env": {
        "AFIP_API_KEY": "",
        "AFIP_API_URL": "https://api.intelliacore.fr"
      }
    }
  }
}
```

## Truth Contract & Privacy

- Every response includes a UTC `corpus_checked_at` timestamp and explicit `verdict_status` (`matched`, `reported_on_public_list`, `official_allowlist`, or `no_known_evidence` — never `"safe"` or `"clean"`).
- Personal identifiers (IBAN / phone) are rejected locally by `afip_threat_explorer` so they never appear in GET URLs; use `afip_screen_identifier` (`POST /api/v1/screening/check`) instead.
