import { z } from "zod";
import { AfipApiError } from "./client.js";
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
];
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
function formatSuccessResult(result) {
    return {
        content: [
            {
                type: "text",
                text: JSON.stringify(result, null, 2),
            },
        ],
    };
}
function formatErrorResult(err) {
    const message = err instanceof AfipApiError
        ? err.message
        : err instanceof Error
            ? err.message
            : String(err);
    return {
        isError: true,
        content: [{ type: "text", text: message }],
    };
}
export function registerAfipTools(server, getClient) {
    // 1. afip_screen_identifier
    server.tool("afip_screen_identifier", "Screen a single identifier (IBAN, FR/MA RIB, phone number, BTC/ETH/TRX/LTC/XRP/TON/Solana crypto wallet, domain, URL, email, or BIC) against Intelliacore confirmed fraud intelligence. Requires AFIP_API_KEY (free Sandbox at https://intelliacore.fr/offre/) or x402 USDC payment.", {
        identifier: z
            .string()
            .min(2)
            .max(500)
            .describe("Identifier to screen (FR/EU IBAN, MA RIB, +33/+212 phone, crypto wallet address, domain, URL, or email)"),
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
            .describe("Optional currency code (e.g., EUR, MAD, USD)"),
        reference: z
            .string()
            .max(120)
            .optional()
            .describe("Optional internal transaction or ticket reference"),
    }, async ({ identifier, identifier_type, amount, currency, reference }) => {
        try {
            const client = getClient();
            const context = {};
            if (amount !== undefined)
                context.amount = amount;
            if (currency !== undefined)
                context.currency = currency;
            if (reference !== undefined)
                context.reference = reference;
            const result = await client.screenIdentifier({
                identifier,
                identifier_type,
                ...(Object.keys(context).length > 0 ? { context } : {}),
            });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 2. afip_screen_batch
    server.tool("afip_screen_batch", "Screen a batch of 1 to 100 mixed identifiers (IBANs, phones, crypto wallets, domains, URLs, emails) in a single synchronous call against Intelliacore. Requires AFIP_API_KEY or x402 USDC.", {
        items: z
            .array(z.object({
            identifier: z.string().min(2).max(500),
            identifier_type: identifierTypeSchema.optional().default("auto"),
        }))
            .min(1)
            .max(100)
            .describe("List of 1 to 100 identifiers to screen"),
    }, async ({ items }) => {
        try {
            const result = await getClient().screenBatch({ items });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 3. afip_inspect_rib_or_invoice
    server.tool("afip_inspect_rib_or_invoice", "Zero-storage forensic inspection of a supplier invoice or bank RIB (text or base64 PDF). Detects Mod-97 errors, ECB/BAM bank code vs stated bank/supplier mismatches, IBAN vs SWIFT/BIC country conflicts, domestic French SIRET paired with foreign IBANs, lookalike/disposable emails, and multiple incremental PDF binary saves (%%EOF >= 3 on text-selectable PDFs <= 5 MB). Works without AFIP_API_KEY.", {
        text_content: z
            .string()
            .max(40_000)
            .optional()
            .default("")
            .describe("Extracted text from the RIB, payment change email, or supplier invoice"),
        pdf_base64: z
            .string()
            .max(6_000_000)
            .optional()
            .describe("Optional base64-encoded PDF document for binary metadata & %%EOF revision inspection"),
        filename: z
            .string()
            .max(180)
            .optional()
            .describe("Optional document filename"),
        stated_supplier_or_bank: z
            .string()
            .max(140)
            .optional()
            .describe("Optional expected bank or supplier name (e.g., 'BNP Paribas', 'Société Générale', 'Attijariwafa') to cross-check against the IBAN bank code"),
    }, async ({ text_content, pdf_base64, filename, stated_supplier_or_bank }) => {
        try {
            if (!text_content.trim() && !pdf_base64) {
                return {
                    isError: true,
                    content: [
                        {
                            type: "text",
                            text: "Provide either 'text_content' or 'pdf_base64' to inspect a RIB or supplier invoice.",
                        },
                    ],
                };
            }
            const result = await getClient().inspectRibOrInvoice({
                text_content,
                ...(pdf_base64 ? { pdf_base64 } : {}),
                ...(filename ? { filename } : {}),
                ...(stated_supplier_or_bank ? { stated_supplier_or_bank } : {}),
            });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 4. afip_inspect_email_eml
    server.tool("afip_inspect_email_eml", "Zero-network passive forensic analysis of a raw .eml email (RFC 5322 headers + MIME body). Detects SPF/DKIM/DMARC authentication failures, Reply-To / Return-Path / From display-name BEC spoofing, malicious link domains, and embedded fake RIB/invoice signals. Works without AFIP_API_KEY.", {
        raw_eml: z
            .string()
            .min(20)
            .max(500_000)
            .describe("Full raw .eml source including RFC 5322 headers (Authentication-Results, From, Reply-To, Received) and body"),
    }, async ({ raw_eml }) => {
        try {
            const result = await getClient().inspectEmailEml({ raw_eml });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 5. afip_inspect_sms_whatsapp
    server.tool("afip_inspect_sms_whatsapp", "Analyze a suspicious SMS or WhatsApp message written in French, English, Arabic, or Moroccan Darija for phishing links, fake bank advisor lures, parcel/ANTAI/Ameli smishing, and mule IBAN/phone extraction. Works without AFIP_API_KEY.", {
        message: z
            .string()
            .min(4)
            .max(4_000)
            .describe("Suspicious SMS or WhatsApp text message (supports FR, EN, Arabic, and Darija)"),
        lang: z
            .enum(["fr", "en"])
            .optional()
            .default("fr")
            .describe("Preferred response language for the diagnostic summary ('fr' or 'en')"),
    }, async ({ message, lang }) => {
        try {
            const result = await getClient().inspectSmsWhatsapp({ message, lang });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 6. afip_storefront_audit
    server.tool("afip_storefront_audit", "Audit an e-commerce storefront or merchant website URL/domain for scam indicators, fake shop infrastructure clustering, live DNS/HTTP liveness, brand impersonation, INSEE SIRENE company match, and dynamic threat score. Requires AFIP_API_KEY or x402 USDC.", {
        url_or_domain: z
            .string()
            .min(3)
            .max(255)
            .describe("Merchant website URL or domain to audit (e.g. 'https://promo-sneakers-paris.shop')"),
        stated_company_or_siret: z
            .string()
            .max(120)
            .optional()
            .describe("Optional stated company legal name or French SIREN/SIRET from the site's legal notice (mentions légales)"),
    }, async ({ url_or_domain, stated_company_or_siret }) => {
        try {
            const result = await getClient().auditStorefront({
                url_or_domain,
                ...(stated_company_or_siret ? { stated_company_or_siret } : {}),
            });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 7. afip_company_kyb_check
    server.tool("afip_company_kyb_check", "Cross-check a company name, domain, or SIREN/SIRET against official French INSEE SIRENE corporate registry data and the public French AMF warning list (data.gouv.fr, Licence Ouverte 2.0). Detects shell age anomalies, dissolved entities, and clone firm impersonation. Requires AFIP_API_KEY or x402 USDC.", {
        query: z
            .string()
            .min(2)
            .max(200)
            .describe("Company legal name, SIREN/SIRET number, or financial entity name to verify"),
        regulator: z
            .string()
            .min(2)
            .max(40)
            .optional()
            .default("amf_france")
            .describe("Regulator list context for clone/blacklist cross-checking (default: 'amf_france')"),
    }, async ({ query, regulator }) => {
        try {
            const result = await getClient().checkCompanyKyb({ query, regulator });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 8. afip_brand_impersonation_scan
    server.tool("afip_brand_impersonation_scan", "Scan confirmed threat-intelligence feeds and Certificate Transparency monitors for active typosquatting, homograph, and lookalike phishing domains targeting a brand. Requires AFIP_API_KEY or x402 USDC.", {
        brand: z
            .string()
            .min(3)
            .max(64)
            .describe("Brand keyword or company slug to scan (e.g. 'paypal', 'revolut', 'qonto', 'bnp-paribas')"),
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
    }, async ({ brand, official_domains, limit }) => {
        try {
            const result = await getClient().scanBrandImpersonation({
                brand,
                official_domains,
                limit,
            });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 9. afip_crypto_wallet_intel
    server.tool("afip_crypto_wallet_intel", "Inspect a cryptocurrency wallet (BTC, ETH/EVM, TRX) for OFAC/sanctions hits, live on-chain balance, transaction velocity, and 1-hop consolidation/cash-out counterparties. Requires AFIP_API_KEY or x402 USDC.", {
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
            .describe("Maximum 1-hop outbound counterparty fan-out to inspect (1-25)"),
    }, async ({ address, max_hops }) => {
        try {
            const result = await getClient().inspectCryptoWallet({
                address,
                max_hops,
            });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 10. afip_threat_explorer
    server.tool("afip_threat_explorer", "Explore the Intelliacore Threat Intelligence Graph for a domain, brand slug, crypto wallet, email, or IP cluster. Works without AFIP_API_KEY in public redacted mode; setting AFIP_API_KEY unlocks full IP addresses, captured HTML titles, extended cluster siblings, and SHA-256 evidence hashes.", {
        query: z
            .string()
            .min(2)
            .max(250)
            .describe("Domain, brand slug (e.g. 'bnp-paribas', 'credit-agricole', 'attijariwafa'), wallet address, or entity query"),
    }, async ({ query }) => {
        try {
            const result = await getClient().exploreThreatIntelligence(query);
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 11. afip_copilot_takedown_brief
    server.tool("afip_copilot_takedown_brief", "Generate a 5-layer forensic investigation brief (DB intelligence + lexical ML + DNS/HTTP live probe + on-chain/INSEE telemetry) and a ready-to-send registrar/hosting abuse takedown notice for a malicious domain, URL, or wallet. Requires AFIP_API_KEY or x402 USDC.", {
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
    }, async ({ target, include_live_probe }) => {
        try {
            const result = await getClient().generateCopilotTakedownBrief({
                target,
                include_live_probe,
            });
            return formatSuccessResult(result);
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    // 12. afip_mutualize_signal
    server.tool("afip_mutualize_signal", "Submit a corroborated fraud indicator (domain, URL, crypto_wallet, bank_account, phone, or email) to the Intelliacore B2B Give-to-Get Mutualization Network and earn +25 to +250 bonus API screening credits. Personal identifiers stay encrypted in AES-256-GCM candidate quarantine until multi-source corroboration. Requires AFIP_API_KEY.", {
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
    }, async ({ indicator_type, value, scam_type, corroboration_type, contributor_sector, evidence_summary, gdpr_lawful_basis_ack, }) => {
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
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
}
