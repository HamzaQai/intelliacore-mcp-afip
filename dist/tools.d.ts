import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { type AfipClient } from "./client.js";
export declare function registerAfipTools(server: McpServer, getClient: () => AfipClient): void;
