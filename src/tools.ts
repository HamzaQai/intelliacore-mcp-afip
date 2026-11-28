import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { AfipApiError, type AfipClient } from "./client.js";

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

const feedbackOutcomeSchema = z.enum([
  "fraud_confirmed",
  "false_positive",
  "withdrawn",
]);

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
  server.tool(
    "afip_screen_identifier",
    "Screen a single identifier (IBAN, FR/MA RIB, phone number, BTC/ETH/TRX/LTC/XRP/TON/Solana crypto wallet, domain, URL, email, or BIC) against Intelliacore AFIP confirmed fraud intelligence. Returns risk score, explicit reasons, evidence provenance, and recommended action. No match is never a green light.",
    {
      identifier: z
        .string()
        .min(2)
        .max(500)
        .describe(
          "Identifier to screen (e.g., FR76 IBAN, MA RIB, +33/+212 phone, crypto wallet address, domain, URL, or email)",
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
        .describe("Optional currency code (e.g., EUR, MAD, USD)"),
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

        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  server.tool(
    "afip_screen_batch",
    "Screen a batch of 1 to 100 mixed identifiers (IBANs, phones, crypto wallets, domains, URLs, emails) in a single synchronous call against Intelliacore AFIP.",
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
        const client = getClient();
        const result = await client.screenBatch({ items });
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  server.tool(
    "afip_report_feedback",
    "Report a confirmed fraud, contest a false positive, or withdraw a prior confirmation back to the Intelliacore AFIP consortium feedback loop.",
    {
      outcome: feedbackOutcomeSchema.describe(
        "Feedback outcome: fraud_confirmed, false_positive, or withdrawn",
      ),
      identifier: z
        .string()
        .min(2)
        .max(500)
        .optional()
        .describe(
          "Identifier being reported (IBAN, phone, crypto wallet, domain, URL, or email)",
        ),
      screening_id: z
        .string()
        .uuid()
        .optional()
        .describe("Optional UUID from a prior screening response"),
      occurred_on: z
        .string()
        .regex(/^\d{4}-\d{2}-\d{2}$/, "Expected YYYY-MM-DD")
        .optional()
        .describe("Optional incident date (YYYY-MM-DD)"),
      typology: z
        .string()
        .max(120)
        .optional()
        .describe("Optional fraud typology (e.g., phishing, bec, impersonation)"),
    },
    async ({ outcome, identifier, screening_id, occurred_on, typology }) => {
      try {
        if (!identifier && !screening_id) {
          return {
            isError: true as const,
            content: [
              {
                type: "text" as const,
                text: "Either 'identifier' or 'screening_id' must be provided.",
              },
            ],
          };
        }

        const client = getClient();
        const result = await client.reportFeedback({
          outcome,
          ...(identifier ? { identifier } : {}),
          ...(screening_id ? { screening_id } : {}),
          ...(occurred_on ? { occurred_on } : {}),
          ...(typology ? { typology } : {}),
        });

        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  server.tool(
    "afip_threat_explorer",
    "Explore the Intelliacore AFIP Threat Intelligence Graph for a domain, brand slug, crypto wallet, email, or IP cluster. Authenticated with AFIP_API_KEY to unlock full IP addresses, captured HTML titles, extended cluster siblings, SHA-256 evidence hashes, and ready-to-send registrar takedown notices.",
    {
      query: z
        .string()
        .min(2)
        .max(250)
        .describe(
          "Domain, brand slug (e.g. 'bnp-paribas', 'credit-agricole', 'attijariwafa'), wallet address, or entity query",
        ),
    },
    async ({ query }) => {
      try {
        const client = getClient();
        const result = await client.exploreThreatIntelligence(query);
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  server.tool(
    "afip_inspect_rib_or_invoice",
    "Zero-storage forensic inspection of a supplier invoice or bank RIB (text or base64 PDF). Detects Mod-97 errors, ECB bank code vs stated bank/supplier mismatches, IBAN vs SWIFT/BIC country conflicts, domestic French SIRET paired with foreign IBANs, lookalike/disposable emails, and PDF editing software tampering (Canva/Photoshop, multiple %%EOF revisions).",
    {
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
        .describe(
          "Optional expected bank or supplier name (e.g., 'BNP Paribas', 'Société Générale') to cross-check against the IBAN bank code",
        ),
    },
    async ({ text_content, pdf_base64, filename, stated_supplier_or_bank }) => {
      try {
        if (!text_content.trim() && !pdf_base64) {
          return {
            isError: true as const,
            content: [
              {
                type: "text" as const,
                text: "Provide either 'text_content' or 'pdf_base64' to inspect a RIB or supplier invoice.",
              },
            ],
          };
        }
        const client = getClient();
        const result = await client.inspectRibOrInvoice({
          text_content,
          ...(pdf_base64 ? { pdf_base64 } : {}),
          ...(filename ? { filename } : {}),
          ...(stated_supplier_or_bank ? { stated_supplier_or_bank } : {}),
        });
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  server.tool(
    "afip_mutualize_signal",
    "Submit a corroborated fraud indicator (domain, URL, crypto_wallet, bank_account, phone, or email) to the Intelliacore B2B Give-to-Get Mutualization Network and earn +25 to +250 free API screening credits upon validation. Personal identifiers (IBAN, phone, email) are encrypted in AES-256-GCM candidate quarantine until multi-source corroboration.",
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
        const client = getClient();
        const result = await client.mutualizeSignal({
          indicator_type,
          value,
          scam_type,
          corroboration_type,
          contributor_sector,
          evidence_summary,
          gdpr_lawful_basis_ack,
        });
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );
}
