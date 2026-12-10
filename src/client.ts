import { randomUUID } from "node:crypto";

export type IdentifierType =
  | "auto"
  | "bank_account"
  | "phone"
  | "crypto_wallet"
  | "domain"
  | "url"
  | "email"
  | "bic";

export interface ScreeningContext {
  amount?: number;
  currency?: string;
  reference?: string;
  [key: string]: unknown;
}

export interface ScreeningCheckRequest {
  identifier: string;
  identifier_type?: IdentifierType;
  context?: ScreeningContext;
}

export interface ScreeningReason {
  code: string;
  label: string;
  weight?: number;
}

export interface ScreeningResult {
  request_id: string;
  match: boolean;
  identifier: {
    type?: string;
    masked?: string;
    valid?: boolean;
    country?: string | null;
  };
  risk?: {
    level: "low" | "medium" | "high" | "critical";
    score: number;
    confidence?: number;
  } | null;
  reasons: ScreeningReason[];
  recommendation?: string | null;
  disclaimer?: string | null;
}

export interface ScreeningBatchRequest {
  items: ScreeningCheckRequest[];
}

export interface ScreeningBatchResponse {
  results: ScreeningResult[];
  matched_count: number;
  total: number;
}

export type FeedbackOutcome =
  | "fraud_confirmed"
  | "false_positive"
  | "withdrawn";

export interface ScreeningFeedbackRequest {
  outcome: FeedbackOutcome;
  identifier?: string;
  screening_id?: string;
  occurred_on?: string;
  typology?: string;
}

export interface ScreeningFeedbackResponse {
  outcome: string;
  status: string;
  identifier_masked?: string;
  counts?: boolean;
}

export interface DocumentInspectRequest {
  text_content?: string;
  pdf_base64?: string;
  xml_base64?: string;
  filename?: string;
  stated_supplier_or_bank?: string;
}

export interface InvoiceInspectApiRequest {
  pdf_base64?: string;
  xml_base64?: string;
  stated_supplier_or_bank?: string;
  language?: "fr" | "en";
  idempotency_key?: string;
}

export interface InvoiceBatchInspectRequest {
  zip_base64: string;
  language?: "fr" | "en";
  idempotency_key?: string;
}

export interface RibChangeCompareRequest {
  new_file_base64: string;
  new_filename?: string;
  previous_file_base64?: string;
  previous_filename?: string;
  previous_iban?: string;
  language?: "fr" | "en";
  idempotency_key?: string;
}

export interface SepaBatchInspectRequest {
  xml_base64: string;
  previous_xml_base64?: string;
  language?: "fr" | "en";
  idempotency_key?: string;
}

export interface InboundEmailInspectRequest {
  eml_base64?: string;
  raw_headers?: string;
  body_text?: string;
  attachment_pdf_base64?: string;
  attachment_xml_base64?: string;
  stated_supplier_or_bank?: string;
  language?: "fr" | "en";
  idempotency_key?: string;
}

export interface TenantDossierInspectRequest {
  pdf_base64?: string;
  text_content?: string;
  language?: "fr" | "en";
  idempotency_key?: string;
}

export interface EmailEmlInspectRequest {
  raw_eml: string;
}

export interface SmsWhatsappInspectRequest {
  message: string;
  lang?: "fr" | "en";
}

export interface StorefrontAuditRequest {
  url_or_domain: string;
  stated_company_or_siret?: string;
}

export interface CompanyKybCheckRequest {
  query: string;
  regulator?: string;
}

export interface BrandImpersonationScanRequest {
  brand: string;
  official_domains?: string[];
  limit?: number;
}

export interface CryptoWalletIntelRequest {
  address: string;
  max_hops?: number;
}

export interface CopilotTakedownBriefRequest {
  target: string;
  include_live_probe?: boolean;
}

export interface MutualizeSignalRequest {
  contributor_sector?: string;
  indicator_type: string;
  value: string;
  scam_type?: string;
  corroboration_type?: string;
  evidence_summary: string;
  gdpr_lawful_basis_ack: boolean;
}

export interface AfipClientConfig {
  apiKey?: string;
  apiUrl?: string;
  xPayment?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export const COMMERCIAL_KEY_GUIDANCE =
  "Get an instant free Sandbox key (500 checks/mo) or commercial API plan at https://intelliacore.fr/offre/ — or pay per call autonomously via x402 USDC on Base (X-PAYMENT header).";

export class AfipApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    const needsUpgradeHint =
      (status === 401 || status === 402 || status === 403) &&
      !detail.includes("intelliacore.fr/offre");
    const fullDetail = needsUpgradeHint
      ? `${detail} (${COMMERCIAL_KEY_GUIDANCE})`
      : detail;
    super(`AFIP API error (${status}): ${fullDetail}`);
    this.name = "AfipApiError";
    this.status = status;
    this.detail = fullDetail;
  }
}

export const DEFAULT_AFIP_API_URL = "https://api.intelliacore.fr";
export const DEFAULT_TIMEOUT_MS = 20_000;
export const DOCUMENT_TIMEOUT_MS = 35_000;
export const BATCH_TIMEOUT_MS = 65_000;
const USER_AGENT = "@intelliacore/mcp-afip/1.5.0";
const MAX_PDF_BASE64_CHARS = 14_200_000;
const MAX_XML_BASE64_CHARS = 2_800_000;
const MAX_SEPA_XML_BASE64_CHARS = 7_000_000;
const MAX_SEPA_XML_DECODED_BYTES = 5 * 1024 * 1024;
const MAX_EML_BASE64_CHARS = 11_200_000;
const MAX_EML_DECODED_BYTES = 8 * 1024 * 1024;
const MAX_ATTACHMENT_PDF_BASE64_CHARS = 8_400_000;
const MAX_ATTACHMENT_PDF_DECODED_BYTES = 6 * 1024 * 1024;
const MAX_ATTACHMENT_XML_DECODED_BYTES = 2 * 1024 * 1024;
const MAX_TENANT_PDF_BASE64_CHARS = 14_000_000;
const MAX_TENANT_PDF_DECODED_BYTES = 10 * 1024 * 1024;
const MAX_ZIP_BASE64_CHARS = 35_000_000;
const IDEMPOTENCY_KEY_RE = /^[\x21-\x7e]{1,128}$/;

function resolveIdempotencyKey(raw?: string): string {
  const cleaned = raw?.trim();
  if (!cleaned) return randomUUID();
  if (!IDEMPOTENCY_KEY_RE.test(cleaned)) {
    throw new AfipApiError(
      422,
      "Parameter 'idempotency_key' must be 1..128 visible ASCII characters without whitespace.",
    );
  }
  return cleaned;
}
const MAX_ZIP_DECODED_BYTES = 25 * 1024 * 1024;
const MAX_RIB_FILE_BASE64_CHARS = 8_200_000;
const MAX_RIB_FILE_DECODED_BYTES = 6_000_000;

function decodeBase64Bounded(
  b64: string,
  maxChars: number,
  maxDecodedBytes: number,
  label: string,
): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "");
  if (!cleaned) {
    throw new AfipApiError(422, `Parameter '${label}' must be a non-empty base64 string.`);
  }
  if (cleaned.length > maxChars) {
    throw new AfipApiError(
      413,
      `Parameter '${label}' exceeds maximum allowed base64 size (${maxChars} chars).`,
    );
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    throw new AfipApiError(422, `Parameter '${label}' is not valid base64.`);
  }
  const buf = Buffer.from(cleaned, "base64");
  if (buf.length === 0) {
    throw new AfipApiError(422, `Decoded '${label}' is empty.`);
  }
  if (buf.length > maxDecodedBytes) {
    throw new AfipApiError(
      413,
      `Decoded '${label}' exceeds maximum allowed size (${maxDecodedBytes} bytes).`,
    );
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function extractHostname(urlOrDomain: string): string {
  const trimmed = urlOrDomain.trim();
  try {
    const parsed = new URL(
      trimmed.includes("://") ? trimmed : `https://${trimmed}`,
    );
    return parsed.hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return (trimmed.split("/")[0] ?? trimmed).toLowerCase().replace(/\.+$/, "");
  }
}

export class AfipClient {
  private readonly apiKey: string;
  private readonly xPayment: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly hasCustomTimeout: boolean;
  private readonly fetchImpl: typeof fetch;

  constructor(config: AfipClientConfig = {}) {
    this.apiKey = (config.apiKey ?? "").trim();
    this.xPayment = (config.xPayment ?? "").trim();
    const rawUrl = (config.apiUrl ?? DEFAULT_AFIP_API_URL).trim();
    this.baseUrl = (rawUrl || DEFAULT_AFIP_API_URL).replace(/\/+$/, "");
    this.hasCustomTimeout = config.timeoutMs !== undefined;
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  private async requestWithTimeout<TResponse>(
    url: string,
    init: Omit<RequestInit, "signal">,
    defaultTimeoutMs?: number,
  ): Promise<TResponse> {
    const effectiveTimeoutMs = this.hasCustomTimeout
      ? this.timeoutMs
      : (defaultTimeoutMs ?? this.timeoutMs);
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(
        new DOMException(
          `Request timed out after ${effectiveTimeoutMs} ms`,
          "TimeoutError",
        ),
      );
    }, effectiveTimeoutMs);
    try {
      const response = await this.fetchImpl(url, { ...init, signal: controller.signal });
      return await this.handleResponse<TResponse>(response);
    } finally {
      clearTimeout(timer);
    }
  }

  get hasCommercialCredentials(): boolean {
    return Boolean(this.apiKey || this.xPayment);
  }

  private ensureCommercialAuth(toolLabel: string): void {
    if (!this.hasCommercialCredentials) {
      throw new AfipApiError(
        401,
        `AFIP_API_KEY is required for '${toolLabel}'. ${COMMERCIAL_KEY_GUIDANCE} Note: public tools (afip_inspect_rib_or_invoice, afip_inspect_email_eml, afip_inspect_sms_whatsapp, afip_threat_explorer) work without an API key.`,
      );
    }
  }

  private ensureApiKeyOnly(toolLabel: string): void {
    if (!this.apiKey) {
      throw new AfipApiError(
        401,
        `Dedicated AFIP_API_KEY (X-API-Key) is required for '${toolLabel}' (x402 X-PAYMENT alone is not supported on this endpoint). ${COMMERCIAL_KEY_GUIDANCE}`,
      );
    }
  }

  private buildHeaders(
    includeJsonBody = false,
    extraHeaders?: Record<string, string>,
  ): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": USER_AGENT,
    };
    if (includeJsonBody) {
      headers["Content-Type"] = "application/json";
    }
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }
    if (this.xPayment) {
      headers["X-PAYMENT"] = this.xPayment;
    }
    if (extraHeaders) {
      Object.assign(headers, extraHeaders);
    }
    return headers;
  }

  private async handleResponse<TResponse>(
    response: Response,
  ): Promise<TResponse> {
    if (!response.ok) {
      let detail = response.statusText || "Request failed";
      try {
        const errorBody = (await response.json()) as {
          detail?: unknown;
          message?: unknown;
          error?: unknown;
        };
        if (typeof errorBody.detail === "string") {
          detail = errorBody.detail;
        } else if (typeof errorBody.message === "string") {
          detail = errorBody.message;
        } else if (typeof errorBody.error === "string") {
          detail = errorBody.error;
        } else if (errorBody.detail !== undefined) {
          detail = JSON.stringify(errorBody.detail);
        }
      } catch {
        // Ignore non-JSON error bodies and keep statusText
      }
      if (response.status === 429) {
        const retryAfter = response.headers.get("retry-after");
        if (retryAfter && !detail.toLowerCase().includes("retry")) {
          detail = `${detail} (Retry-After: ${retryAfter}s)`;
        }
      }
      throw new AfipApiError(response.status, detail);
    }

    return (await response.json()) as TResponse;
  }

  private async getJson<TResponse>(
    path: string,
    options: { requireAuth?: boolean; toolLabel?: string; timeoutMs?: number } = {},
  ): Promise<TResponse> {
    if (options.requireAuth) {
      this.ensureCommercialAuth(options.toolLabel ?? path);
    }
    const url = `${this.baseUrl}${path}`;
    return this.requestWithTimeout<TResponse>(
      url,
      {
        method: "GET",
        headers: this.buildHeaders(false),
      },
      options.timeoutMs,
    );
  }

  private async postJson<TResponse>(
    path: string,
    body: unknown,
    options: {
      requireAuth?: boolean;
      toolLabel?: string;
      extraHeaders?: Record<string, string>;
      timeoutMs?: number;
    } = {},
  ): Promise<TResponse> {
    if (options.requireAuth) {
      this.ensureCommercialAuth(options.toolLabel ?? path);
    }
    const url = `${this.baseUrl}${path}`;
    return this.requestWithTimeout<TResponse>(
      url,
      {
        method: "POST",
        headers: this.buildHeaders(true, options.extraHeaders),
        body: JSON.stringify(body),
      },
      options.timeoutMs,
    );
  }

  private async postFormData<TResponse>(
    path: string,
    form: FormData,
    options: {
      requireAuth?: boolean;
      toolLabel?: string;
      extraHeaders?: Record<string, string>;
      timeoutMs?: number;
    } = {},
  ): Promise<TResponse> {
    if (options.requireAuth) {
      this.ensureCommercialAuth(options.toolLabel ?? path);
    }
    const url = `${this.baseUrl}${path}`;
    return this.requestWithTimeout<TResponse>(
      url,
      {
        method: "POST",
        headers: this.buildHeaders(false, options.extraHeaders),
        body: form,
      },
      options.timeoutMs,
    );
  }

  // 1. afip_screen_identifier
  async screenIdentifier(
    request: ScreeningCheckRequest,
  ): Promise<ScreeningResult> {
    return this.postJson<ScreeningResult>("/api/v1/screening/check", request, {
      requireAuth: true,
      toolLabel: "afip_screen_identifier",
    });
  }

  // 2. afip_screen_batch
  async screenBatch(
    request: ScreeningBatchRequest,
  ): Promise<ScreeningBatchResponse> {
    return this.postJson<ScreeningBatchResponse>(
      "/api/v1/screening/batch",
      request,
      {
        requireAuth: true,
        toolLabel: "afip_screen_batch",
      },
    );
  }

  // 3. afip_inspect_rib_or_invoice (public / optional X-API-Key)
  async inspectRibOrInvoice(
    request: DocumentInspectRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/acquisition/inspect-document",
      request,
      { requireAuth: false },
    );
  }

  // 4. afip_inspect_email_eml (public / optional X-API-Key)
  async inspectEmailEml(
    request: EmailEmlInspectRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/acquisition/ingest-eml",
      request,
      { requireAuth: false },
    );
  }

  // 5. afip_inspect_sms_whatsapp (public / optional X-API-Key)
  async inspectSmsWhatsapp(
    request: SmsWhatsappInspectRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/acquisition/whatsapp-assistant",
      {
        message: request.message,
        lang: request.lang ?? "fr",
      },
      { requireAuth: false },
    );
  }

  // 6. afip_storefront_audit (POST /api/v1/self-serve/storefront-audit with fallback to POST /api/v1/self-serve/threat-intel)
  async auditStorefront(
    request: StorefrontAuditRequest,
  ): Promise<Record<string, unknown>> {
    this.ensureCommercialAuth("afip_storefront_audit");
    const rawTarget = request.url_or_domain.trim();
    const domain = extractHostname(rawTarget);
    const payload: Record<string, unknown> = {
      url_or_domain: rawTarget,
      ...(request.stated_company_or_siret
        ? { stated_company_or_siret: request.stated_company_or_siret.trim() }
        : {}),
    };

    try {
      return await this.postJson<Record<string, unknown>>(
        "/api/v1/self-serve/storefront-audit",
        payload,
        { requireAuth: true, toolLabel: "afip_storefront_audit" },
      );
    } catch (err) {
      if (
        err instanceof AfipApiError &&
        (err.status === 404 || err.status === 405)
      ) {
        const fallback = await this.postJson<Record<string, unknown>>(
          "/api/v1/self-serve/threat-intel",
          { domains: [domain] },
          { requireAuth: true, toolLabel: "afip_storefront_audit" },
        );
        return {
          audited_url: rawTarget,
          audited_domain: domain,
          endpoint_used: "/api/v1/self-serve/threat-intel",
          ...fallback,
        };
      }
      throw err;
    }
  }

  // 7. afip_company_kyb_check (GET /api/v1/self-serve/regulator-cross-check?q=...)
  async checkCompanyKyb(
    request: CompanyKybCheckRequest,
  ): Promise<Record<string, unknown>> {
    const q = request.query.trim();
    const params = new URLSearchParams({
      q,
      entity: q,
    });
    if (request.regulator && request.regulator.trim()) {
      params.set("regulator", request.regulator.trim());
    }
    return this.getJson<Record<string, unknown>>(
      `/api/v1/self-serve/regulator-cross-check?${params.toString()}`,
      { requireAuth: true, toolLabel: "afip_company_kyb_check" },
    );
  }

  // 8. afip_brand_impersonation_scan (POST /api/v1/self-serve/brand-monitor)
  async scanBrandImpersonation(
    request: BrandImpersonationScanRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/self-serve/brand-monitor",
      {
        brand: request.brand.trim(),
        official_domains: request.official_domains ?? [],
        limit: request.limit ?? 50,
      },
      { requireAuth: true, toolLabel: "afip_brand_impersonation_scan" },
    );
  }

  // 9. afip_crypto_wallet_intel (POST /api/v1/self-serve/crypto-intel)
  async inspectCryptoWallet(
    request: CryptoWalletIntelRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/self-serve/crypto-intel",
      {
        address: request.address.trim(),
        max_hops: request.max_hops ?? 10,
      },
      { requireAuth: true, toolLabel: "afip_crypto_wallet_intel" },
    );
  }

  // 10. afip_threat_explorer (GET /api/v1/self-serve/explorer?q=... — public or authenticated)
  async exploreThreatIntelligence(
    query: string,
  ): Promise<Record<string, unknown>> {
    const trimmed = query.trim();
    const compact = trimmed.replace(/[\s.-]/g, "");
    const looksLikeIban = /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/i.test(compact);
    const looksLikePhone = /^\+?\d{8,15}$/.test(compact);
    if (looksLikeIban || looksLikePhone) {
      throw new AfipApiError(
        400,
        "Personal identifiers (IBAN / phone) must never be sent in GET URL query strings. Use afip_screen_identifier (POST /api/v1/screening/check) instead.",
      );
    }
    const encoded = encodeURIComponent(trimmed);
    return this.getJson<Record<string, unknown>>(
      `/api/v1/self-serve/explorer?q=${encoded}`,
      { requireAuth: false },
    );
  }

  // 11. afip_copilot_takedown_brief (POST /api/v1/self-serve/copilot-investigate)
  async generateCopilotTakedownBrief(
    request: CopilotTakedownBriefRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/self-serve/copilot-investigate",
      {
        target: request.target.trim(),
        include_live_probe: request.include_live_probe ?? true,
      },
      { requireAuth: true, toolLabel: "afip_copilot_takedown_brief" },
    );
  }

  // 12. afip_mutualize_signal (POST /api/v1/acquisition/mutualize)
  async mutualizeSignal(
    request: MutualizeSignalRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/acquisition/mutualize",
      request,
      { requireAuth: true, toolLabel: "afip_mutualize_signal" },
    );
  }

  // 13. afip_catalog_and_pricing (GET /api/v1/catalog — public)
  async getCatalogAndPricing(): Promise<Record<string, unknown>> {
    return this.getJson<Record<string, unknown>>("/api/v1/catalog", {
      requireAuth: false,
    });
  }

  // 14. afip_inspect_invoice (POST /api/v1/documents/invoice/inspect)
  async inspectInvoice(
    request: InvoiceInspectApiRequest,
  ): Promise<Record<string, unknown>> {
    const pdf = request.pdf_base64?.trim();
    const xml = request.xml_base64?.trim();
    if (!pdf && !xml) {
      throw new AfipApiError(
        422,
        "Provide at least one of 'pdf_base64' or 'xml_base64'.",
      );
    }
    if (pdf && pdf.length > MAX_PDF_BASE64_CHARS) {
      throw new AfipApiError(
        413,
        `Parameter 'pdf_base64' exceeds maximum allowed size (${MAX_PDF_BASE64_CHARS} chars).`,
      );
    }
    if (xml && xml.length > MAX_XML_BASE64_CHARS) {
      throw new AfipApiError(
        413,
        `Parameter 'xml_base64' exceeds maximum allowed size (${MAX_XML_BASE64_CHARS} chars).`,
      );
    }
    const idempotencyKey = request.idempotency_key?.trim() || randomUUID();
    return this.postJson<Record<string, unknown>>(
      "/api/v1/documents/invoice/inspect",
      {
        ...(pdf ? { pdf_base64: pdf } : {}),
        ...(xml ? { xml_base64: xml } : {}),
        ...(request.stated_supplier_or_bank
          ? { stated_supplier_or_bank: request.stated_supplier_or_bank.trim() }
          : {}),
        language: request.language ?? "en",
      },
      {
        requireAuth: true,
        toolLabel: "afip_inspect_invoice",
        extraHeaders: { "Idempotency-Key": idempotencyKey },
        timeoutMs: DOCUMENT_TIMEOUT_MS,
      },
    );
  }

  // 15. afip_inspect_invoice_batch (POST /api/v1/documents/lot/inspect)
  async inspectInvoiceBatch(
    request: InvoiceBatchInspectRequest,
  ): Promise<Record<string, unknown>> {
    const bytes = decodeBase64Bounded(
      request.zip_base64,
      MAX_ZIP_BASE64_CHARS,
      MAX_ZIP_DECODED_BYTES,
      "zip_base64",
    );
    const form = new FormData();
    form.append(
      "archive",
      new Blob([bytes as BlobPart], { type: "application/zip" }),
      "batch.zip",
    );
    form.append("language", request.language ?? "en");
    const idempotencyKey = request.idempotency_key?.trim() || randomUUID();
    return this.postFormData<Record<string, unknown>>(
      "/api/v1/documents/lot/inspect",
      form,
      {
        requireAuth: true,
        toolLabel: "afip_inspect_invoice_batch",
        extraHeaders: { "Idempotency-Key": idempotencyKey },
        timeoutMs: BATCH_TIMEOUT_MS,
      },
    );
  }

  // 16. afip_compare_rib_change (POST /api/v1/documents/rib-change/compare)
  async compareRibChange(
    request: RibChangeCompareRequest,
  ): Promise<Record<string, unknown>> {
    const newBytes = decodeBase64Bounded(
      request.new_file_base64,
      MAX_RIB_FILE_BASE64_CHARS,
      MAX_RIB_FILE_DECODED_BYTES,
      "new_file_base64",
    );
    const prevB64 = request.previous_file_base64?.trim();
    const prevIban = request.previous_iban?.trim();
    if (!prevB64 && !prevIban) {
      throw new AfipApiError(
        422,
        "Provide either 'previous_file_base64' or 'previous_iban'.",
      );
    }
    const form = new FormData();
    const newName = (request.new_filename || "new_document.pdf").trim() || "new_document.pdf";
    form.append(
      "new_file",
      new Blob([newBytes as BlobPart], { type: "application/octet-stream" }),
      newName,
    );
    if (prevB64) {
      const prevBytes = decodeBase64Bounded(
        prevB64,
        MAX_RIB_FILE_BASE64_CHARS,
        MAX_RIB_FILE_DECODED_BYTES,
        "previous_file_base64",
      );
      const prevName =
        (request.previous_filename || "previous_document.pdf").trim() ||
        "previous_document.pdf";
      form.append(
        "previous_file",
        new Blob([prevBytes as BlobPart], { type: "application/octet-stream" }),
        prevName,
      );
    } else if (prevIban) {
      form.append("previous_iban", prevIban);
    }
    form.append("language", request.language ?? "en");
    const idempotencyKey = request.idempotency_key?.trim() || randomUUID();
    return this.postFormData<Record<string, unknown>>(
      "/api/v1/documents/rib-change/compare",
      form,
      {
        requireAuth: true,
        toolLabel: "afip_compare_rib_change",
        extraHeaders: { "Idempotency-Key": idempotencyKey },
        timeoutMs: DOCUMENT_TIMEOUT_MS,
      },
    );
  }

  // 17. afip_inspect_sepa_batch (POST /api/v1/documents/sepa/inspect)
  async inspectSepaBatch(
    request: SepaBatchInspectRequest,
  ): Promise<Record<string, unknown>> {
    this.ensureApiKeyOnly("afip_inspect_sepa_batch");
    const idempotencyKey = resolveIdempotencyKey(request.idempotency_key);
    const xmlBytes = decodeBase64Bounded(
      request.xml_base64,
      MAX_SEPA_XML_BASE64_CHARS,
      MAX_SEPA_XML_DECODED_BYTES,
      "xml_base64",
    );
    const form = new FormData();
    form.append(
      "file",
      new Blob([xmlBytes as BlobPart], { type: "application/xml" }),
      "sepa_batch.xml",
    );
    const prevB64 = request.previous_xml_base64?.trim();
    if (prevB64) {
      const prevBytes = decodeBase64Bounded(
        prevB64,
        MAX_SEPA_XML_BASE64_CHARS,
        MAX_SEPA_XML_DECODED_BYTES,
        "previous_xml_base64",
      );
      form.append(
        "previous_file",
        new Blob([prevBytes as BlobPart], { type: "application/xml" }),
        "previous_sepa_batch.xml",
      );
    }
    form.append("language", request.language ?? "fr");
    return this.postFormData<Record<string, unknown>>(
      "/api/v1/documents/sepa/inspect",
      form,
      {
        requireAuth: true,
        toolLabel: "afip_inspect_sepa_batch",
        extraHeaders: { "Idempotency-Key": idempotencyKey },
        timeoutMs: DOCUMENT_TIMEOUT_MS,
      },
    );
  }

  // 18. afip_inspect_inbound_email (POST /api/v1/documents/inbound-email/inspect)
  async inspectInboundEmail(
    request: InboundEmailInspectRequest,
  ): Promise<Record<string, unknown>> {
    this.ensureApiKeyOnly("afip_inspect_inbound_email");
    const idempotencyKey = resolveIdempotencyKey(request.idempotency_key);
    const eml = request.eml_base64?.trim();
    const rawHeaders = request.raw_headers?.trim();
    const bodyText = request.body_text?.trim();
    const attPdf = request.attachment_pdf_base64?.trim();
    const attXml = request.attachment_xml_base64?.trim();
    if (!eml && !rawHeaders && !bodyText && !attPdf && !attXml) {
      throw new AfipApiError(
        422,
        "Provide at least one of 'eml_base64', 'raw_headers', 'body_text', 'attachment_pdf_base64', or 'attachment_xml_base64'.",
      );
    }
    if (eml) {
      decodeBase64Bounded(eml, MAX_EML_BASE64_CHARS, MAX_EML_DECODED_BYTES, "eml_base64");
    }
    if (attPdf) {
      decodeBase64Bounded(
        attPdf,
        MAX_ATTACHMENT_PDF_BASE64_CHARS,
        MAX_ATTACHMENT_PDF_DECODED_BYTES,
        "attachment_pdf_base64",
      );
    }
    if (attXml) {
      decodeBase64Bounded(
        attXml,
        MAX_XML_BASE64_CHARS,
        MAX_ATTACHMENT_XML_DECODED_BYTES,
        "attachment_xml_base64",
      );
    }
    const payload: Record<string, unknown> = {
      language: request.language ?? "fr",
    };
    if (eml) payload.eml_base64 = eml;
    if (rawHeaders) payload.raw_headers = rawHeaders;
    if (bodyText) payload.body_text = bodyText;
    if (attPdf) payload.attachment_pdf_base64 = attPdf;
    if (attXml) payload.attachment_xml_base64 = attXml;
    if (request.stated_supplier_or_bank?.trim()) {
      payload.stated_supplier_or_bank = request.stated_supplier_or_bank.trim();
    }
    return this.postJson<Record<string, unknown>>(
      "/api/v1/documents/inbound-email/inspect",
      payload,
      {
        requireAuth: true,
        toolLabel: "afip_inspect_inbound_email",
        extraHeaders: { "Idempotency-Key": idempotencyKey },
        timeoutMs: DOCUMENT_TIMEOUT_MS,
      },
    );
  }

  // 19. afip_inspect_tenant_dossier (POST /api/v1/documents/tenant-dossier/inspect)
  async inspectTenantDossier(
    request: TenantDossierInspectRequest,
  ): Promise<Record<string, unknown>> {
    this.ensureApiKeyOnly("afip_inspect_tenant_dossier");
    const idempotencyKey = resolveIdempotencyKey(request.idempotency_key);
    const pdfB64 = request.pdf_base64?.trim();
    const textContent = request.text_content?.trim();
    if (!pdfB64 && !textContent) {
      throw new AfipApiError(
        422,
        "Provide at least 'pdf_base64' or 'text_content' for tenant dossier inspection.",
      );
    }
    if (pdfB64) {
      decodeBase64Bounded(
        pdfB64,
        MAX_TENANT_PDF_BASE64_CHARS,
        MAX_TENANT_PDF_DECODED_BYTES,
        "pdf_base64",
      );
    }
    const payload: Record<string, unknown> = {
      language: request.language ?? "fr",
    };
    if (pdfB64) payload.pdf_base64 = pdfB64;
    if (textContent) payload.text_content = textContent;
    return this.postJson<Record<string, unknown>>(
      "/api/v1/documents/tenant-dossier/inspect",
      payload,
      {
        requireAuth: true,
        toolLabel: "afip_inspect_tenant_dossier",
        extraHeaders: { "Idempotency-Key": idempotencyKey },
        timeoutMs: DOCUMENT_TIMEOUT_MS,
      },
    );
  }

  // 20. afip_check_wallet_balance (GET /api/v1/self-serve/wallet)
  async checkWalletBalance(): Promise<Record<string, unknown>> {
    this.ensureApiKeyOnly("afip_check_wallet_balance");
    return this.getJson<Record<string, unknown>>("/api/v1/self-serve/wallet", {
      requireAuth: true,
      toolLabel: "afip_check_wallet_balance",
    });
  }

  // Retained programmatic helper for SDK callers
  async reportFeedback(
    request: ScreeningFeedbackRequest,
  ): Promise<ScreeningFeedbackResponse> {
    return this.postJson<ScreeningFeedbackResponse>(
      "/api/v1/screening/feedback",
      request,
      { requireAuth: true, toolLabel: "reportFeedback" },
    );
  }
}
