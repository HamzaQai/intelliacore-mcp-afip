#!/usr/bin/env node
import { AfipClient } from "./client.js";
export declare const MCP_SERVER_VERSION = "1.2.0";
export declare function createClientFromEnv(): AfipClient;
export declare function main(): Promise<void>;
