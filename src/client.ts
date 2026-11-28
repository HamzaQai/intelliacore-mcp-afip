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
  apiKey: string;
  apiUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export class AfipApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(`AFIP API error (${status}): ${detail}`);
    this.name = "AfipApiError";
    this.status = status;
    this.detail = detail;
  }
}

export const DEFAULT_AFIP_API_URL = "https://api.intelliacore.fr";
const DEFAULT_TIMEOUT_MS = 15_000;
const USER_AGENT = "@intelliacore/mcp-afip/1.1.0";

export class AfipClient {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(config: AfipClientConfig) {
    const trimmedKey = config.apiKey.trim();
    if (!trimmedKey) {
      throw new Error(
        "AFIP_API_KEY is required. Set the AFIP_API_KEY environment variable with your Intelliacore API key.",
      );
    }
    this.apiKey = trimmedKey;
    const rawUrl = (config.apiUrl ?? DEFAULT_AFIP_API_URL).trim();
    this.baseUrl = (rawUrl || DEFAULT_AFIP_API_URL).replace(/\/+$/, "");
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = config.fetchImpl ?? fetch;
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
        };
        if (typeof errorBody.detail === "string") {
          detail = errorBody.detail;
        } else if (typeof errorBody.message === "string") {
          detail = errorBody.message;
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

  private async getJson<TResponse>(path: string): Promise<TResponse> {
    const url = `${this.baseUrl}${path}`;
    const response = await this.fetchImpl(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "X-API-Key": this.apiKey,
        "User-Agent": USER_AGENT,
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return this.handleResponse<TResponse>(response);
  }

  private async postJson<TResponse>(
    path: string,
    body: unknown,
  ): Promise<TResponse> {
    const url = `${this.baseUrl}${path}`;
    const response = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-API-Key": this.apiKey,
        "User-Agent": USER_AGENT,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return this.handleResponse<TResponse>(response);
  }

  async screenIdentifier(
    request: ScreeningCheckRequest,
  ): Promise<ScreeningResult> {
    return this.postJson<ScreeningResult>("/api/v1/screening/check", request);
  }

  async screenBatch(
    request: ScreeningBatchRequest,
  ): Promise<ScreeningBatchResponse> {
    return this.postJson<ScreeningBatchResponse>(
      "/api/v1/screening/batch",
      request,
    );
  }

  async reportFeedback(
    request: ScreeningFeedbackRequest,
  ): Promise<ScreeningFeedbackResponse> {
    return this.postJson<ScreeningFeedbackResponse>(
      "/api/v1/screening/feedback",
      request,
    );
  }

  async exploreThreatIntelligence(
    query: string,
  ): Promise<Record<string, unknown>> {
    const encoded = encodeURIComponent(query.trim());
    return this.getJson<Record<string, unknown>>(
      `/api/v1/self-serve/explorer?q=${encoded}`,
    );
  }

  async inspectRibOrInvoice(
    request: DocumentInspectRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/acquisition/inspect-document",
      request,
    );
  }

  async mutualizeSignal(
    request: MutualizeSignalRequest,
  ): Promise<Record<string, unknown>> {
    return this.postJson<Record<string, unknown>>(
      "/api/v1/acquisition/mutualize",
      request,
    );
  }
}
