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
  filename?: string;
  stated_supplier_or_bank?: string;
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
const DEFAULT_TIMEOUT_MS = 20_000;
const USER_AGENT = "@intelliacore/mcp-afip/1.2.0";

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
  private readonly fetchImpl: typeof fetch;

  constructor(config: AfipClientConfig = {}) {
    this.apiKey = (config.apiKey ?? "").trim();
    this.xPayment = (config.xPayment ?? "").trim();
    const rawUrl = (config.apiUrl ?? DEFAULT_AFIP_API_URL).trim();
    this.baseUrl = (rawUrl || DEFAULT_AFIP_API_URL).replace(/\/+$/, "");
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = config.fetchImpl ?? fetch;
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

  private buildHeaders(includeJsonBody = false): Record<string, string> {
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
      throw new AfipApiError(response.status, detail);
    }

    return (await response.json()) as TResponse;
  }

  private async getJson<TResponse>(
    path: string,
    options: { requireAuth?: boolean; toolLabel?: string } = {},
  ): Promise<TResponse> {
    if (options.requireAuth) {
      this.ensureCommercialAuth(options.toolLabel ?? path);
    }
    const url = `${this.baseUrl}${path}`;
    const response = await this.fetchImpl(url, {
      method: "GET",
      headers: this.buildHeaders(false),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return this.handleResponse<TResponse>(response);
  }

  private async postJson<TResponse>(
    path: string,
    body: unknown,
    options: { requireAuth?: boolean; toolLabel?: string } = {},
  ): Promise<TResponse> {
    if (options.requireAuth) {
      this.ensureCommercialAuth(options.toolLabel ?? path);
    }
    const url = `${this.baseUrl}${path}`;
    const response = await this.fetchImpl(url, {
      method: "POST",
      headers: this.buildHeaders(true),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return this.handleResponse<TResponse>(response);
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
    const encoded = encodeURIComponent(query.trim());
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
