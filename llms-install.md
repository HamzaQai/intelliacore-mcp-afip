# Installing Intelliacore Fraud Intelligence MCP (`@intelliacore/mcp-afip`)

This guide allows AI coding assistants (Cline, Roo Code, Claude Code, Cursor, Windsurf) to configure **Intelliacore Fraud Intelligence** automatically in one step.

## Option 1 — Zero-Install Remote Streamable HTTP (Recommended)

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

- `X-API-Key` is **optional** for the 4 free public tools (`afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_inspect_sms_whatsapp`, `afip_threat_explorer`). You may omit `headers` completely to start immediately with zero API key.
- For all 12 tools (commercial screening, brand watch, live crypto RPC, storefront audit, KYB), get a free 500-check/month Sandbox key (no credit card) at https://intelliacore.fr/en/offer/#abonnement-direct.

## Option 2 — Local `stdio` via npm (`@intelliacore/mcp-afip`)

Requires Node.js `>= 20`. No manual clone or build is needed:

```json
{
  "mcpServers": {
    "intelliacore": {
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

After adding the configuration, verify that the MCP server connects cleanly and exposes the Intelliacore tools (`afip_inspect_rib_or_invoice`, `afip_inspect_email_eml`, `afip_threat_explorer`, `afip_screen_identifier`, etc.).
