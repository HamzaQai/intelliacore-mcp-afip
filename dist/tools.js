import { z } from "zod";
import { AfipApiError } from "./client.js";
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
    server.tool("afip_screen_identifier", "Screen a single identifier (IBAN, FR/MA RIB, phone number, BTC/ETH/TRX/LTC/XRP/TON/Solana crypto wallet, domain, URL, email, or BIC) against Intelliacore AFIP confirmed fraud intelligence. Returns risk score, explicit reasons, evidence provenance, and recommended action. No match is never a green light.", {
        identifier: z
            .string()
            .min(2)
            .max(500)
            .describe("Identifier to screen (e.g., FR76 IBAN, MA RIB, +33/+212 phone, crypto wallet address, domain, URL, or email)"),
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
            return {
                content: [
                    {
                        type: "text",
                        text: JSON.stringify(result, null, 2),
                    },
                ],
            };
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    server.tool("afip_screen_batch", "Screen a batch of 1 to 100 mixed identifiers (IBANs, phones, crypto wallets, domains, URLs, emails) in a single synchronous call against Intelliacore AFIP.", {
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
            const client = getClient();
            const result = await client.screenBatch({ items });
            return {
                content: [
                    {
                        type: "text",
                        text: JSON.stringify(result, null, 2),
                    },
                ],
            };
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
    server.tool("afip_report_feedback", "Report a confirmed fraud, contest a false positive, or withdraw a prior confirmation back to the Intelliacore AFIP consortium feedback loop.", {
        outcome: feedbackOutcomeSchema.describe("Feedback outcome: fraud_confirmed, false_positive, or withdrawn"),
        identifier: z
            .string()
            .min(2)
            .max(500)
            .optional()
            .describe("Identifier being reported (IBAN, phone, crypto wallet, domain, URL, or email)"),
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
    }, async ({ outcome, identifier, screening_id, occurred_on, typology }) => {
        try {
            if (!identifier && !screening_id) {
                return {
                    isError: true,
                    content: [
                        {
                            type: "text",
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
                        type: "text",
                        text: JSON.stringify(result, null, 2),
                    },
                ],
            };
        }
        catch (err) {
            return formatErrorResult(err);
        }
    });
}
