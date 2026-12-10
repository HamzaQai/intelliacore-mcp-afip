import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { AfipApiError, type AfipClient } from "./client.js";

export const AFIP_TOOL_NAMES = [
  "afip_screen_identifier",
  "afip_screen_batch",
  "afip_inspect_rib_or_invoice",
  "afip_inspect_email_eml",
  "afip_inspect_sms_whatsapp",
  "afip_storefront_audit",
  "afip_company_kyb_check",
  "afip_brand_impersonation_scan",
  "afip_crypto_wallet_intel",
  "afip_threat_explorer",
  "afip_copilot_takedown_brief",
  "afip_mutualize_signal",
  "afip_catalog_and_pricing",
  "afip_inspect_invoice",
  "afip_inspect_invoice_batch",
  "afip_compare_rib_change",
  "afip_inspect_sepa_batch",
  "afip_inspect_inbound_email",
  "afip_inspect_tenant_dossier",
  "afip_check_wallet_balance",
] as const;

const identifierTypeSchema = z.enum([
  "auto",
  "bank_account",
  "phone",
  "crypto_wallet",
  "domain",
  "url",
  "email",
  "bic",
]);

function formatSuccessResult(result: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(result, null, 2),
      },
    ],
  };
}

function formatErrorResult(err: unknown) {
  const message =
    err instanceof AfipApiError
      ? err.message
      : err instanceof Error
        ? err.message
        : String(err);
  return {
    isError: true as const,
    content: [{ type: "text" as const, text: message }],
  };
}

export function registerAfipTools(
  server: McpServer,
  getClient: () => AfipClient,
): void {
  // 1. afip_screen_identifier
  server.tool(
    "afip_screen_identifier",
    "Check a single identifier (IBAN, E.164 phone number, BTC/ETH/TRX/LTC/XRP/TON/Solana crypto wallet, domain, URL, Unicode/Punycode email, or BIC) against over 2 million entries from public threat lists and our proof rules, separating proven findings from reported sightings with origin and date. Requires AFIP_API_KEY (free Sandbox at https://intelliacore.fr/en/offer/) or x402 USDC payment.",
    {
      identifier: z
        .string()
        .min(2)
        .max(500)
        .describe(
          "Identifier to check (IBAN, E.164 phone, crypto wallet address, domain, URL, email, or BIC)",
        ),
      identifier_type: identifierTypeSchema
        .optional()
        .default("auto")
        .describe("Identifier type, or 'auto' to detect automatically"),
      amount: z
        .number()
        .positive()
        .optional()
        .describe("Optional transaction amount (non-PII context)"),
      currency: z
        .string()
        .min(3)
        .max(10)
        .optional()
        .describe("Optional ISO currency code (e.g., EUR, USD, GBP)"),
      reference: z
        .string()
        .max(120)
        .optional()
        .describe("Optional internal transaction or ticket reference"),
    },
    async ({ identifier, identifier_type, amount, currency, reference }) => {
      try {
        const client = getClient();
        const context: Record<string, unknown> = {};
        if (amount !== undefined) context.amount = amount;
        if (currency !== undefined) context.currency = currency;
        if (reference !== undefined) context.reference = reference;

        const result = await client.screenIdentifier({
          identifier,
          identifier_type,
          ...(Object.keys(context).length > 0 ? { context } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 2. afip_screen_batch
  server.tool(
    "afip_screen_batch",
    "Screen a batch of 1 to 100 mixed identifiers (IBANs, phones, crypto wallets, domains, URLs, emails) in a single synchronous call against Intelliacore. Requires AFIP_API_KEY or x402 USDC.",
    {
      items: z
        .array(
          z.object({
            identifier: z.string().min(2).max(500),
            identifier_type: identifierTypeSchema.optional().default("auto"),
          }),
        )
        .min(1)
        .max(100)
        .describe("List of 1 to 100 identifiers to screen"),
    },
    async ({ items }) => {
      try {
        const result = await getClient().screenBatch({ items });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 3. afip_inspect_rib_or_invoice
  server.tool(
    "afip_inspect_rib_or_invoice",
    "Zero-storage Supplier & Invoice Check in RAM (text or base64 PDF <= 5 MB). Verifies ISO 7064 Mod-97 IBAN checksums, IBAN vs SWIFT/BIC country alignment, bank/company registries where covered (returns not_checked otherwise — see https://intelliacore.fr/en/coverage/), lookalike/disposable emails, and multiple incremental PDF binary saves (%%EOF >= 3 on text-selectable PDFs). Works without AFIP_API_KEY.",
    {
      text_content: z
        .string()
        .max(40_000)
        .optional()
        .default("")
        .describe("Extracted text from the bank-change notice, email, or supplier invoice"),
      pdf_base64: z
        .string()
        .max(8_500_000)
        .optional()
        .describe("Optional base64-encoded PDF document for binary metadata & %%EOF revision inspection"),
      xml_base64: z
        .string()
        .max(2_800_000)
        .optional()
        .describe("Optional base64-encoded Factur-X/CII or UBL XML invoice"),
      filename: z
        .string()
        .max(180)
        .optional()
        .describe("Optional document filename"),
      stated_supplier_or_bank: z
        .string()
        .max(140)
        .optional()
        .describe(
          "Optional expected bank or supplier name to cross-check against the IBAN bank directory where covered",
        ),
    },
    async ({ text_content, pdf_base64, xml_base64, filename, stated_supplier_or_bank }) => {
      try {
        if (!text_content.trim() && !pdf_base64 && !xml_base64) {
          return {
            isError: true as const,
            content: [
              {
                type: "text" as const,
                text: "Provide 'text_content', 'pdf_base64', or 'xml_base64' to inspect a supplier invoice or bank notice.",
              },
            ],
          };
        }
        const result = await getClient().inspectRibOrInvoice({
          text_content,
          ...(pdf_base64 ? { pdf_base64 } : {}),
          ...(xml_base64 ? { xml_base64 } : {}),
          ...(filename ? { filename } : {}),
          ...(stated_supplier_or_bank ? { stated_supplier_or_bank } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 4. afip_inspect_email_eml
  server.tool(
    "afip_inspect_email_eml",
    "Zero-network passive analysis of a raw .eml email (RFC 5322 headers + MIME body). Detects SPF/DKIM/DMARC authentication failures, Reply-To / Return-Path / From display-name BEC spoofing, suspicious link domains, and embedded bank-detail redirects. Works without AFIP_API_KEY.",
    {
      raw_eml: z
        .string()
        .min(20)
        .max(500_000)
        .describe("Full raw .eml source including RFC 5322 headers (Authentication-Results, From, Reply-To, Received) and body"),
    },
    async ({ raw_eml }) => {
      try {
        const result = await getClient().inspectEmailEml({ raw_eml });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 5. afip_inspect_sms_whatsapp
  server.tool(
    "afip_inspect_sms_whatsapp",
    "Analyze a suspicious SMS or chat message for phishing links, fake advisor lures, delivery smishing, and embedded IBAN/phone/wallet extraction. Works without AFIP_API_KEY.",
    {
      message: z
        .string()
        .min(4)
        .max(4_000)
        .describe("Suspicious SMS or messaging text"),
      lang: z
        .enum(["fr", "en"])
        .optional()
        .default("en")
        .describe("Preferred response language for the summary ('en' or 'fr')"),
    },
    async ({ message, lang }) => {
      try {
        const result = await getClient().inspectSmsWhatsapp({ message, lang });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 6. afip_storefront_audit
  server.tool(
    "afip_storefront_audit",
    "Check an e-commerce storefront or merchant website URL/domain for open-list phishing matches, brand impersonation signals, live DNS/HTTP status, and corporate registry concordance where covered (unconnected jurisdictions return not_checked). Requires AFIP_API_KEY or x402 USDC.",
    {
      url_or_domain: z
        .string()
        .min(3)
        .max(255)
        .describe("Merchant website URL or domain to check (e.g. 'https://promo-sneakers-outlet.shop')"),
      stated_company_or_siret: z
        .string()
        .max(120)
        .optional()
        .describe("Optional stated company legal name or national registration ID from the site's legal notice"),
    },
    async ({ url_or_domain, stated_company_or_siret }) => {
      try {
        const result = await getClient().auditStorefront({
          url_or_domain,
          ...(stated_company_or_siret ? { stated_company_or_siret } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 7. afip_company_kyb_check
  server.tool(
    "afip_company_kyb_check",
    "Cross-check a company name, domain, or registration ID against connected open corporate and public warning registries. Coverage varies by country — returns not_checked when no local registry is connected (see https://intelliacore.fr/en/coverage/). Requires AFIP_API_KEY or x402 USDC.",
    {
      query: z
        .string()
        .min(2)
        .max(200)
        .describe("Company legal name, domain, or registration number to check"),
      regulator: z
        .string()
        .min(2)
        .max(40)
        .optional()
        .describe("Optional public warning-list code (coverage varies by jurisdiction)"),
    },
    async ({ query, regulator }) => {
      try {
        const result = await getClient().checkCompanyKyb({ query, regulator });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 8. afip_brand_impersonation_scan
  server.tool(
    "afip_brand_impersonation_scan",
    "Brand Watch: scan Certificate Transparency logs (crt.sh), permutation/DNS checks, and attributed open threat lists for active typosquatting, homograph, and lookalike phishing domains targeting a brand while excluding declared official domains. Requires AFIP_API_KEY or x402 USDC.",
    {
      brand: z
        .string()
        .min(3)
        .max(64)
        .describe("Brand keyword or company slug to scan (e.g. 'paypal', 'revolut', 'stripe')"),
      official_domains: z
        .array(z.string().min(3).max(255))
        .max(20)
        .optional()
        .default([])
        .describe("Legitimate official domains belonging to the brand to exclude from alerts"),
      limit: z
        .number()
        .int()
        .min(1)
        .max(200)
        .optional()
        .default(50)
        .describe("Maximum number of lookalike domains to return (1-200)"),
    },
    async ({ brand, official_domains, limit }) => {
      try {
        const result = await getClient().scanBrandImpersonation({
          brand,
          official_domains,
          limit,
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 9. afip_crypto_wallet_intel
  server.tool(
    "afip_crypto_wallet_intel",
    "Inspect a cryptocurrency wallet (BTC, ETH/EVM, TRX) for OFAC SDN sanctions status, live public RPC balance/activity, and BTC 1-hop outbound recipients. Requires AFIP_API_KEY or x402 USDC.",
    {
      address: z
        .string()
        .min(20)
        .max(120)
        .describe("Cryptocurrency wallet address (BTC, 0x EVM/ETH, or T... TRON)"),
      max_hops: z
        .number()
        .int()
        .min(1)
        .max(25)
        .optional()
        .default(10)
        .describe("Maximum 1-hop outbound recipient fan-out to inspect (1-25)"),
    },
    async ({ address, max_hops }) => {
      try {
        const result = await getClient().inspectCryptoWallet({
          address,
          max_hops,
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 10. afip_threat_explorer
  server.tool(
    "afip_threat_explorer",
    "Explore the Intelliacore Base and attributed open-list sightings for a domain, brand slug, crypto wallet, email, or IP cluster. Works without AFIP_API_KEY in public redacted mode; setting AFIP_API_KEY unlocks full IP clusters, captured HTML titles, and SHA-256 proofs.",
    {
      query: z
        .string()
        .min(2)
        .max(250)
        .describe(
          "Domain, brand slug (e.g. 'paypal', 'revolut', 'stripe'), wallet address, or entity query",
        ),
    },
    async ({ query }) => {
      try {
        const result = await getClient().exploreThreatIntelligence(query);
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 11. afip_copilot_takedown_brief
  server.tool(
    "afip_copilot_takedown_brief",
    "Generate a multi-layer technical brief (attributed list check + lexical rules + live DNS/HTTP probe + on-chain/registry check where covered) and a registrar/hosting abuse notice draft for a suspicious domain, URL, or wallet. Requires AFIP_API_KEY or x402 USDC.",
    {
      target: z
        .string()
        .min(3)
        .max(250)
        .describe("Suspicious domain, URL, crypto wallet, or entity to investigate"),
      include_live_probe: z
        .boolean()
        .optional()
        .default(true)
        .describe("Perform live DNS/HTTP infrastructure liveness & clustering probe"),
    },
    async ({ target, include_live_probe }) => {
      try {
        const result = await getClient().generateCopilotTakedownBrief({
          target,
          include_live_probe,
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 12. afip_mutualize_signal
  server.tool(
    "afip_mutualize_signal",
    "Submit a corroborated fraud indicator (domain, URL, crypto_wallet, bank_account, phone, or email) to the Intelliacore B2B Give-to-Get Mutualization Network and earn +25 to +250 bonus API screening credits. Personal identifiers stay encrypted in AES-256-GCM candidate quarantine until multi-source corroboration. Requires AFIP_API_KEY.",
    {
      indicator_type: z
        .enum([
          "domain",
          "url",
          "crypto_wallet",
          "bank_account",
          "phone",
          "email",
        ])
        .describe("Type of fraud indicator being contributed"),
      value: z
        .string()
        .min(4)
        .max(500)
        .describe("Raw indicator value (domain, URL, wallet, IBAN, phone, or email)"),
      scam_type: z
        .string()
        .min(3)
        .max(64)
        .optional()
        .default("phishing_credentials")
        .describe("Fraud typology (e.g. bec_fake_rib, phishing_credentials, crypto_drainer, bank_impersonation)"),
      corroboration_type: z
        .string()
        .min(3)
        .max(64)
        .optional()
        .default("internal_soc_verified")
        .describe("Internal verification level (e.g. internal_soc_verified, confirmed_loss_report, supplier_bec_attempt)"),
      contributor_sector: z
        .string()
        .min(3)
        .max(64)
        .optional()
        .default("fintech_and_psp")
        .describe("Contributor sector (e.g. bank_tier1, fintech_and_psp, accounting_erp, ecommerce_merchant)"),
      evidence_summary: z
        .string()
        .min(12)
        .max(1000)
        .describe("Non-PII forensic summary explaining how the fraudulent indicator was observed (12-1000 chars)"),
      gdpr_lawful_basis_ack: z
        .boolean()
        .describe("Confirm GDPR Art. 6(1)(f) antifraud legitimate interest and absence of victim PII in evidence_summary"),
    },
    async ({
      indicator_type,
      value,
      scam_type,
      corroboration_type,
      contributor_sector,
      evidence_summary,
      gdpr_lawful_basis_ack,
    }) => {
      try {
        const result = await getClient().mutualizeSignal({
          indicator_type,
          value,
          scam_type,
          corroboration_type,
          contributor_sector,
          evidence_summary,
          gdpr_lawful_basis_ack,
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 13. afip_catalog_and_pricing
  server.tool(
    "afip_catalog_and_pricing",
    "Return Intelliacore's public machine-readable catalog of products, credit packs, API credit costs, and endpoints. Works without AFIP_API_KEY (0 credits).",
    {},
    async () => {
      try {
        const result = await getClient().getCatalogAndPricing();
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 14. afip_inspect_invoice
  server.tool(
    "afip_inspect_invoice",
    "Authenticated zero-storage Document & Invoice Check in RAM (PDF <= 10 MiB decoded and/or Factur-X/CII/UBL XML <= 2 MB decoded). Checks IBAN/BIC alignment, embedded XML vs visible PDF consistency, arithmetic totals, and PDF structure (15 credits, idempotent). Requires AFIP_API_KEY.",
    {
      pdf_base64: z
        .string()
        .max(14_200_000)
        .optional()
        .describe("Optional base64-encoded PDF invoice (<= 10 MiB decoded)"),
      xml_base64: z
        .string()
        .max(2_800_000)
        .optional()
        .describe("Optional base64-encoded Factur-X/CII or UBL XML invoice (<= 2 MB decoded)"),
      stated_supplier_or_bank: z
        .string()
        .max(140)
        .optional()
        .describe("Optional expected supplier or bank name"),
      language: z
        .enum(["fr", "en"])
        .optional()
        .default("en")
        .describe("Response language for signal titles ('en' or 'fr')"),
      idempotency_key: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional idempotency key (auto-generated UUID v4 if omitted)"),
    },
    async ({ pdf_base64, xml_base64, stated_supplier_or_bank, language, idempotency_key }) => {
      try {
        const result = await getClient().inspectInvoice({
          ...(pdf_base64 ? { pdf_base64 } : {}),
          ...(xml_base64 ? { xml_base64 } : {}),
          ...(stated_supplier_or_bank ? { stated_supplier_or_bank } : {}),
          language,
          ...(idempotency_key ? { idempotency_key } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 15. afip_inspect_invoice_batch
  server.tool(
    "afip_inspect_invoice_batch",
    "Authenticated zero-storage ZIP batch invoice inspection in RAM (up to 50 PDF/XML invoices, <= 25 MiB ZIP). Detects per-file anomalies plus cross-invoice IBAN/entity/duplicate contradictions (10 credits per analyzed file, idempotent). Requires AFIP_API_KEY.",
    {
      zip_base64: z
        .string()
        .min(4)
        .max(35_000_000)
        .describe("Base64-encoded ZIP archive containing up to 50 PDF/XML invoices (<= 25 MiB decoded)"),
      language: z
        .enum(["fr", "en"])
        .optional()
        .default("en")
        .describe("Response language for signal titles ('en' or 'fr')"),
      idempotency_key: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional idempotency key (auto-generated UUID v4 if omitted)"),
    },
    async ({ zip_base64, language, idempotency_key }) => {
      try {
        const result = await getClient().inspectInvoiceBatch({
          zip_base64,
          language,
          ...(idempotency_key ? { idempotency_key } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 16. afip_compare_rib_change
  server.tool(
    "afip_compare_rib_change",
    "Authenticated zero-storage bank-details-change comparison in RAM: compares a new PDF/XML invoice or bank notice against a previous reference document or previous IBAN, returning structured diff and two-validator callback checklist (20 credits, idempotent). Requires AFIP_API_KEY.",
    {
      new_file_base64: z
        .string()
        .min(4)
        .max(8_200_000)
        .describe("Base64-encoded new PDF or Factur-X/UBL XML document (<= 6 MB decoded)"),
      new_filename: z
        .string()
        .max(180)
        .optional()
        .default("new_document.pdf")
        .describe("Optional label/filename for the new document"),
      previous_file_base64: z
        .string()
        .max(8_200_000)
        .optional()
        .describe("Optional base64-encoded previous reference PDF/XML document (<= 6 MB decoded)"),
      previous_filename: z
        .string()
        .max(180)
        .optional()
        .default("previous_document.pdf")
        .describe("Optional label/filename for the previous document"),
      previous_iban: z
        .string()
        .max(64)
        .optional()
        .describe("Optional previous reference IBAN (if previous_file_base64 is omitted)"),
      language: z
        .enum(["fr", "en"])
        .optional()
        .default("en")
        .describe("Response language ('en' or 'fr')"),
      idempotency_key: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional idempotency key (auto-generated UUID v4 if omitted)"),
    },
    async ({
      new_file_base64,
      new_filename,
      previous_file_base64,
      previous_filename,
      previous_iban,
      language,
      idempotency_key,
    }) => {
      try {
        const result = await getClient().compareRibChange({
          new_file_base64,
          new_filename,
          ...(previous_file_base64 ? { previous_file_base64 } : {}),
          previous_filename,
          ...(previous_iban ? { previous_iban } : {}),
          language,
          ...(idempotency_key ? { idempotency_key } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 17. afip_inspect_sepa_batch
  server.tool(
    "afip_inspect_sepa_batch",
    "Zero-storage pre-bank forensic audit of an ISO 20022 SEPA XML batch (pain.001 credit transfers or pain.008 direct debits, <= 500 ops) with optional stateless N vs N-1 comparison to detect silent IBAN swaps, duplicates, shared IBANs, EMI rails, and CtrlSum tampering (20 credits, idempotent). Requires AFIP_API_KEY.",
    {
      xml_base64: z
        .string()
        .min(4)
        .max(7_000_000)
        .describe("Base64-encoded ISO 20022 pain.001 or pain.008 XML file (<= 5 MiB decoded)"),
      previous_xml_base64: z
        .string()
        .max(7_000_000)
        .optional()
        .describe("Optional base64-encoded prior N-1 SEPA XML batch for stateless diff (<= 5 MiB decoded)"),
      language: z
        .enum(["fr", "en"])
        .optional()
        .default("fr")
        .describe("Response language ('fr' or 'en')"),
      idempotency_key: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional idempotency key (auto-generated UUID v4 if omitted)"),
    },
    async ({ xml_base64, previous_xml_base64, language, idempotency_key }) => {
      try {
        const result = await getClient().inspectSepaBatch({
          xml_base64,
          ...(previous_xml_base64 ? { previous_xml_base64 } : {}),
          language,
          ...(idempotency_key ? { idempotency_key } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 18. afip_inspect_inbound_email
  server.tool(
    "afip_inspect_inbound_email",
    "Zero-storage forensic BEC triage of a forwarded supplier/invoice email (.eml base64 or raw headers + body + PDF/XML attachments) in RAM (15 credits, idempotent). Requires AFIP_API_KEY.",
    {
      eml_base64: z
        .string()
        .max(11_200_000)
        .optional()
        .describe("Optional base64-encoded raw RFC 822 .eml message (<= 8 MiB decoded)"),
      raw_headers: z
        .string()
        .max(65_536)
        .optional()
        .describe("Optional raw email headers"),
      body_text: z
        .string()
        .max(100_000)
        .optional()
        .describe("Optional plain-text email body"),
      attachment_pdf_base64: z
        .string()
        .max(8_400_000)
        .optional()
        .describe("Optional base64-encoded PDF attachment (<= 6 MiB decoded)"),
      attachment_xml_base64: z
        .string()
        .max(2_800_000)
        .optional()
        .describe("Optional base64-encoded XML attachment"),
      stated_supplier_or_bank: z
        .string()
        .max(140)
        .optional()
        .describe("Optional stated supplier or bank name"),
      language: z
        .enum(["fr", "en"])
        .optional()
        .default("fr")
        .describe("Response language ('fr' or 'en')"),
      idempotency_key: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional idempotency key (auto-generated UUID v4 if omitted)"),
    },
    async ({
      eml_base64,
      raw_headers,
      body_text,
      attachment_pdf_base64,
      attachment_xml_base64,
      stated_supplier_or_bank,
      language,
      idempotency_key,
    }) => {
      try {
        const result = await getClient().inspectInboundEmail({
          ...(eml_base64 ? { eml_base64 } : {}),
          ...(raw_headers ? { raw_headers } : {}),
          ...(body_text ? { body_text } : {}),
          ...(attachment_pdf_base64 ? { attachment_pdf_base64 } : {}),
          ...(attachment_xml_base64 ? { attachment_xml_base64 } : {}),
          ...(stated_supplier_or_bank ? { stated_supplier_or_bank } : {}),
          language,
          ...(idempotency_key ? { idempotency_key } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 19. afip_inspect_tenant_dossier
  server.tool(
    "afip_inspect_tenant_dossier",
    "Zero-storage forensic check of a French tenant income document or DGFiP tax notice (earnings arithmetic, RFR/RBG coherence, SPI format, ANTS 2D-Doc, PDF structure, zero PII retained) (15 credits, idempotent). Requires AFIP_API_KEY.",
    {
      pdf_base64: z
        .string()
        .max(14_000_000)
        .optional()
        .describe("Optional base64-encoded PDF tenant document (<= 10 MiB decoded)"),
      text_content: z
        .string()
        .max(120_000)
        .optional()
        .describe("Optional extracted text or raw 2D-Doc string"),
      language: z
        .enum(["fr", "en"])
        .optional()
        .default("fr")
        .describe("Response language ('fr' or 'en')"),
      idempotency_key: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional idempotency key (auto-generated UUID v4 if omitted)"),
    },
    async ({ pdf_base64, text_content, language, idempotency_key }) => {
      try {
        const result = await getClient().inspectTenantDossier({
          ...(pdf_base64 ? { pdf_base64 } : {}),
          ...(text_content ? { text_content } : {}),
          language,
          ...(idempotency_key ? { idempotency_key } : {}),
        });
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 20. afip_check_wallet_balance
  server.tool(
    "afip_check_wallet_balance",
    "Return the authenticated organization's remaining prepaid credits, monthly included quota, and budget caps (0 credits). Requires AFIP_API_KEY.",
    {},
    async () => {
      try {
        const result = await getClient().checkWalletBalance();
        return formatSuccessResult(result);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );
}
