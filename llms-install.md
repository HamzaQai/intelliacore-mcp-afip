# Installing Intelliacore Fraud Intelligence MCP (`@intelliacore/mcp-afip` `v1.4.0`)

This guide allows AI coding assistants (Cline, Roo Code, Claude Code, Cursor, Windsurf) to configure **Intelliacore Fraud Intelligence** in one step.

## Option 1 — Zero-Install Remote Streamable HTTP (Recommended, 12 Native Tools)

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

- `X-API-Key` is **optional** for the 4 keyless remote tools (`afip_catalog_and_pricing`, `afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`). You may omit `headers` completely to start immediately with zero API key.
- For all 12 remote native tools (adding `afip_screen_identifier`, `afip_storefront_audit`, `afip_brand_impersonation_scan`, `afip_crypto_wallet_intel`, `afip_company_kyb_check`, `afip_inspect_invoice`, `afip_inspect_invoice_batch`, and `afip_compare_rib_change`), get a free 500-check/month Sandbox key (no credit card) at https://intelliacore.fr/en/offer/#abonnement-direct, use prepaid credit packs (€29 / €99 / €299), or settle per request with `x402` USDC on Base (`X-PAYMENT`).

## Option 2 — Local `stdio` via npm (`@intelliacore/mcp-afip`, All 16 Tools)

Requires Node.js `>= 20`. No manual clone or build is needed. Exposes all 16 tools (the 12 remote tools plus `afip_screen_batch`, `afip_threat_explorer`, `afip_copilot_takedown_brief`, and `afip_mutualize_signal`):

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "npx",
      "args": ["-y", "@intelliacore/mcp-afip"],
      "env": {
        "AFIP_API_KEY": ""
      }
    }
  }
}
```

## Verification

After adding the configuration, verify that the MCP server connects cleanly and exposes the Intelliacore tools (`afip_catalog_and_pricing`, `afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_invoice`, `afip_inspect_invoice_batch`, `afip_compare_rib_change`, `afip_screen_identifier`, etc.). Every output is a timestamped technical signal — a signal, not proof.
