# `@intelliacore/mcp-afip`

Official [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Intelliacore AFIP** — the Agentic Fraud Intelligence Platform.

Equip Claude Desktop, Cursor, Windsurf, OpenAI Agents, or any MCP-compatible AI agent with real-time, evidence-backed fraud screening across:

- **Bank accounts**: FR/EU IBANs, Moroccan 24-digit RIBs, BICs
- **Phone numbers**: French (`+33`), Moroccan (`+212`), and international numbers
- **Crypto wallets**: BTC, ETH, TRX, LTC, XRP, TON, and Solana
- **Web & messaging**: phishing domains, URLs, and scammer emails

> Every match returns a risk score, explicit reasons, dated evidence provenance, and a recommended next action. No match is never a green light; final decision always remains with your organisation.

## Tools

| Tool | Description |
| --- | --- |
| `afip_screen_identifier` | Screen a single identifier (`auto`, `bank_account`, `phone`, `crypto_wallet`, `domain`, `url`, `email`, `bic`) with optional transaction context (`amount`, `currency`, `reference`). |
| `afip_screen_batch` | Screen 1 to 100 mixed identifiers in a single synchronous call. |
| `afip_report_feedback` | Report `fraud_confirmed`, `false_positive`, or `withdrawn` back to the consortium feedback loop. |

## Quickstart

### 1. Run via `npx`

```bash
AFIP_API_KEY="your_api_key" npx -y @intelliacore/mcp-afip
```

### 2. Claude Desktop / Cursor (`mcp.json`)

```json
{
  "mcpServers": {
    "intelliacore-afip": {
      "command": "npx",
      "args": ["-y", "@intelliacore/mcp-afip"],
      "env": {
        "AFIP_API_KEY": "your_api_key",
        "AFIP_API_URL": "https://api.intelliacore.fr"
      }
    }
  }
}
```

### 3. Smithery

Connect this repository folder (`packages/mcp-afip`) directly on [Smithery](https://smithery.ai) using the included [`smithery.yaml`](./smithery.yaml) and [`Dockerfile`](./Dockerfile).

### 4. Official MCP Registry

Publish to the official MCP Registry using [`server.json`](./server.json):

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
