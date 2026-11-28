# `@intelliacore/mcp-afip` (v1.1.0)

Official [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Intelliacore AFIP** — the Agentic Fraud Intelligence Platform (`https://intelliacore.fr` · `https://api.intelliacore.fr`).

Equip Claude Desktop, Cursor, Windsurf, OpenAI Agents, Antigravity, or any MCP-compatible AI agent with real-time, evidence-backed fraud intelligence, document forensics, and B2B Give-to-Get mutualization across:

- **Bank accounts & Supplier Invoices**: FR/EU IBANs (ISO 7064 Mod-97 + 499 official ECB bank codes), Moroccan 24-digit RIBs, SWIFT/BIC cross-checks, and zero-storage Fake RIB / Supplier Invoice PDF forensics
- **Phone numbers**: French (`+33` mapped across 20,573 official ARCEP operator ranges), Moroccan (`+212`), and international E.164 numbers
- **Crypto wallets**: BTC, ETH, TRX, LTC, XRP, TON, and Solana (including 1-hop on-chain consolidation hub attribution)
- **Web & messaging**: `2.06M+` confirmed phishing domains & URLs, lexical ML v3 (`ROC-AUC = 0.9475`), RFC 6962 Certificate Transparency interceptions, and scammer emails

> Every match returns a risk score, explicit reasons, dated SHA-256 evidence provenance, and a recommended next action. No match is never a green light; final decision always remains with your organisation.

## Tools (v1.1.0 — 6 Tools)

| Tool | Endpoint | Description |
| --- | --- | --- |
| `afip_screen_identifier` | `POST /api/v1/screening/check` | Screen a single identifier (`auto`, `bank_account`, `phone`, `crypto_wallet`, `domain`, `url`, `email`, `bic`) with optional transaction context (`amount`, `currency`, `reference`). Sub-50 ms latency. |
| `afip_screen_batch` | `POST /api/v1/screening/batch` | Screen 1 to 100 mixed identifiers in a single synchronous call. |
| `afip_threat_explorer` | `GET /api/v1/self-serve/explorer` | Explore the Threat Intelligence Graph for a domain, brand slug, wallet, or IP cluster. Unlocks full IPs, HTML titles, cluster siblings, SHA-256 proof hashes, and registrar takedown notices with `AFIP_API_KEY`. |
| `afip_inspect_rib_or_invoice` | `POST /api/v1/acquisition/inspect-document` | Zero-storage Fake RIB & Supplier Invoice forensics (text or base64 PDF): detects bank-code vs stated supplier/bank mismatches, IBAN/BIC conflicts, domestic SIRET + foreign IBAN anomalies, and Canva/Photoshop PDF tampering. |
| `afip_mutualize_signal` | `POST /api/v1/acquisition/mutualize` | Submit a corroborated fraud indicator to the B2B Give-to-Get Mutualization Network and earn `+25` to `+250` free API screening credits (`POTENTIAL_VICTIM_OR_MULE` personal identifiers stay encrypted in AES-256-GCM quarantine). |
| `afip_report_feedback` | `POST /api/v1/screening/feedback` | Report `fraud_confirmed`, `false_positive`, or `withdrawn` back to the consortium feedback loop. |

## Get a Free API Key in 10 Seconds

Generate an instant `afip_...` Sandbox key (500 free checks/month, no credit card) at **[https://intelliacore.fr/offre/](https://intelliacore.fr/offre/)**.

## Quickstart

### 1. Run via `npx`

```bash
AFIP_API_KEY="afip_your_key" npx -y @intelliacore/mcp-afip
```

### 2. Claude Desktop / Cursor / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "npx",
      "args": ["-y", "@intelliacore/mcp-afip"],
      "env": {
        "AFIP_API_KEY": "afip_your_key",
        "AFIP_API_URL": "https://api.intelliacore.fr"
      }
    }
  }
}
```

### 3. Smithery & Official MCP Registry

- **Smithery**: Connect this repository (`HamzaQai/intelliacore-mcp-afip` or `packages/mcp-afip`) directly on [Smithery](https://smithery.ai) using [`smithery.yaml`](./smithery.yaml) and [`Dockerfile`](./Dockerfile).
- **Official MCP Registry**: Publish using [`server.json`](./server.json):

```bash
npm publish --access public
mcp-publisher publish
```

## Development

```bash
npm install
npm run typecheck
npm test
npm run build
```
