#!/usr/bin/env node
import { realpathSync } from "node:fs";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { AfipClient, DEFAULT_AFIP_API_URL } from "./client.js";
import { registerAfipTools } from "./tools.js";

export const MCP_SERVER_VERSION = "1.5.0";
// Must accommodate the maximum 25 MiB ZIP base64 payload (~35M chars) plus JSON-RPC envelope overhead,
// while staying bounded against unbounded stdio memory growth (SDK default is 10 MiB).
export const MCP_STDIO_MAX_BUFFER_SIZE = 40 * 1024 * 1024;

export function createStdioTransport(
  stdin: Readable = process.stdin,
  stdout: Writable = process.stdout,
): StdioServerTransport {
  return new StdioServerTransport(stdin, stdout, {
    maxBufferSize: MCP_STDIO_MAX_BUFFER_SIZE,
  });
}

export function createClientFromEnv(): AfipClient {
  return new AfipClient({
    apiKey: process.env.AFIP_API_KEY ?? "",
    apiUrl: process.env.AFIP_API_URL ?? DEFAULT_AFIP_API_URL,
    xPayment: process.env.AFIP_X402_PAYMENT ?? "",
  });
}

export async function main(): Promise<void> {
  const server = new McpServer({
    name: "intelliacore-afip",
    version: MCP_SERVER_VERSION,
  });

  // Construct client lazily so registries and zero-key public/acquisition tools
  // work immediately without requiring AFIP_API_KEY at startup.
  let cachedClient: AfipClient | null = null;
  const getClient = (): AfipClient => {
    if (!cachedClient) {
      cachedClient = createClientFromEnv();
    }
    return cachedClient;
  };

  registerAfipTools(server, getClient);

  const transport = createStdioTransport();
  await server.connect(transport);
}

function isExecutedDirectly(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  main().catch((err) => {
    console.error("Fatal error starting @intelliacore/mcp-afip:", err);
    process.exit(1);
  });
}
