import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { type AfipClient } from "./client.js";
export declare const AFIP_TOOL_NAMES: readonly ["afip_screen_identifier", "afip_screen_batch", "afip_inspect_rib_or_invoice", "afip_inspect_email_eml", "afip_inspect_sms_whatsapp", "afip_storefront_audit", "afip_company_kyb_check", "afip_brand_impersonation_scan", "afip_crypto_wallet_intel", "afip_threat_explorer", "afip_copilot_takedown_brief", "afip_mutualize_signal"];
export declare function registerAfipTools(server: McpServer, getClient: () => AfipClient): void;
