#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { AfipClient, DEFAULT_AFIP_API_URL } from "./client.js";
import { registerAfipTools } from "./tools.js";

function createClientFromEnv(): AfipClient {
  return new AfipClient({
    apiKey: process.env.AFIP_API_KEY ?? "",
    apiUrl: process.env.AFIP_API_URL ?? DEFAULT_AFIP_API_URL,
  });
}

async function main(): Promise<void> {
  const server = new McpServer({
    name: "intelliacore-afip",
    version: "1.0.0",
  });

  // Lazily construct the client on first tool call so MCP registries and
  // clients can inspect tools/list without requiring credentials at boot.
  let cachedClient: AfipClient | null = null;
  const getClient = (): AfipClient => {
    if (!cachedClient) {
      cachedClient = createClientFromEnv();
    }
    return cachedClient;
  };

  registerAfipTools(server, getClient);

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("Fatal error starting @intelliacore/mcp-afip:", err);
  process.exit(1);
});
